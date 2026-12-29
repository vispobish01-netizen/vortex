#include "backend.h"

#include <QClipboard>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcess>
#include <QRegularExpression>
#include <QtEndian>
#include <algorithm>
#include <cmath>

namespace {

constexpr quint32 kMaxFrameSize = 16U * 1024U * 1024U;
constexpr int kMaxChartSamples = 60;
constexpr int kMaxLogs = 400;

QString extractPort(const QString &addr) {
    const int idx = addr.lastIndexOf(':');
    if (idx >= 0 && idx + 1 < addr.size()) {
        const QString p = addr.mid(idx + 1);
        bool ok = false;
        p.toInt(&ok);
        if (ok)
            return p;
    }
    return QStringLiteral("—");
}

QString formatTimeAgo(qint64 epochSecs) {
    if (epochSecs <= 0)
        return QStringLiteral("never");
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const qint64 diff = std::max<qint64>(0, now - epochSecs);
    if (diff < 60)
        return QString::number(diff) + QStringLiteral("s ago");
    if (diff < 3600)
        return QString::number(diff / 60) + QStringLiteral("m ago");
    if (diff < 86400)
        return QString::number(diff / 3600) + QStringLiteral("h ago");
    return QString::number(diff / 86400) + QStringLiteral("d ago");
}

QString kindTag(const QString &kind) {
    const QString k = kind.toLower();
    if (k == "vless")
        return QStringLiteral("VLESS");
    if (k == "vmess")
        return QStringLiteral("VMESS");
    if (k == "trojan")
        return QStringLiteral("TROJAN");
    if (k == "ss")
        return QStringLiteral("SS");
    if (k == "hy2")
        return QStringLiteral("HY2");
    if (k == "tuic")
        return QStringLiteral("TUIC");
    if (k == "anytls")
        return QStringLiteral("ANYTLS");
    if (k == "xray")
        return QStringLiteral("XRAY");
    return kind.toUpper();
}

QString displayTransport(const QString &transport, const QString &security) {
    const QString t = transport.toLower();
    const QString s = security.toLower();
    if (t == "quic")
        return QStringLiteral("UDP/QUIC");
    if (t == "ws")
        return QStringLiteral("TCP+WS");
    if (t == "grpc")
        return QStringLiteral("TCP+gRPC");
    if (t == "xhttp")
        return QStringLiteral("TCP+XHTTP");
    if (t == "xdrive")
        return QStringLiteral("TCP+XDrive");
    if (t == "httpupgrade")
        return QStringLiteral("TCP+HTTPUp");
    if (t == "h2")
        return QStringLiteral("TCP+H2");
    if (t == "udp")
        return QStringLiteral("UDP");
    if (t == "tcp") {
        if (s == "reality")
            return QStringLiteral("TCP+Reality");
        return QStringLiteral("TCP");
    }
    return t.isEmpty() || t == "unknown" ? QStringLiteral("—") : t.toUpper();
}

QString displaySecurity(const QString &security, const QString &tlsVersion) {
    const QString s = security.toLower();
    if (s == "reality")
        return QStringLiteral("Reality");
    if (s == "tls")
        return tlsVersion.isEmpty() ? QStringLiteral("TLS") : QStringLiteral("TLS ") + tlsVersion;
    if (s == "none")
        return QStringLiteral("none (warn)");
    return QStringLiteral("—");
}

bool isTcpTransport(const QString &transport) {
    const QString t = transport.toLower();
    return t == "tcp" || t == "ws" || t == "grpc" || t == "h2" || t == "xhttp" || t == "xdrive"
           || t == "httpupgrade";
}

bool isUdpTransport(const QString &transport) {
    const QString t = transport.toLower();
    return t == "udp" || t == "quic";
}

} // namespace

Backend::Backend(const QString &socketPath, bool demoMode, QObject *parent)
    : QObject(parent),
      m_socketPath(resolveSocketPath(socketPath)),
      m_demoMode(demoMode) {
    m_routingPresets = QVariantMap{
        {"bypass_lan", true},
        {"block_ads", true},
        {"direct_domestic", false},
        {"proxy_all", true},
        {"tls_fragment", false},
        {"ipv6", false},
        {"fake_dns", false},
        {"dns_remote", QStringLiteral("1.1.1.1")},
        {"tun_mtu", 1400},
    };
    m_leakReport = QVariantMap{{"ran", false}, {"running", false}};
    m_speedReport = QVariantMap{{"ran", false}, {"running", false}};
    m_reconReport = QVariantMap{{"ran", false}, {"running", false}};
    m_coreDoctor = QVariantMap{{"healthy", true}, {"issues", QStringList{}}};
    m_analytics = QVariantMap{
        {"totalRxText", QStringLiteral("0 B")},
        {"totalTxText", QStringLiteral("0 B")},
        {"topNodes", QVariantList{}},
    };

    m_uptimeTimer.setInterval(1000);
    connect(&m_uptimeTimer, &QTimer::timeout, this, [this] {
        if (m_connected) {
            ++m_uptimeSecs;
            emit uptimeChanged();
        }
    });

    m_toastTimer.setSingleShot(true);
    m_toastTimer.setInterval(4500);
    connect(&m_toastTimer, &QTimer::timeout, this, [this] { dismissToast(); });

    m_reconnectTimer.setSingleShot(true);
    connect(&m_reconnectTimer, &QTimer::timeout, this, &Backend::connectEventStream);

    connect(&m_eventSocket, &QLocalSocket::connected, this, [this] {
        m_reconnectMs = 1000;
        m_daemonOnline = true;
        emit statusChanged();
        m_eventSocket.write(encodeFrame(QJsonObject{{"action", "SubscribeEvents"}}));
        m_eventSocket.flush();
        refreshAll();
    });
    connect(&m_eventSocket, &QLocalSocket::readyRead, this, &Backend::onEventSocketReadyRead);
    connect(&m_eventSocket, &QLocalSocket::disconnected, this, [this] {
        if (!m_demoMode) {
            m_daemonOnline = false;
            emit statusChanged();
            m_reconnectTimer.start(m_reconnectMs);
            m_reconnectMs = std::min(m_reconnectMs * 2, 8000);
        }
    });
    connect(&m_eventSocket, &QLocalSocket::errorOccurred, this, [this](QLocalSocket::LocalSocketError) {
        if (!m_demoMode) {
            m_daemonOnline = false;
            emit statusChanged();
            if (!m_reconnectTimer.isActive()) {
                m_reconnectTimer.start(m_reconnectMs);
                m_reconnectMs = std::min(m_reconnectMs * 2, 8000);
            }
        }
    });

    if (m_demoMode) {
        loadDemoDataset();
    } else {
        connectEventStream();
    }
}

Backend::~Backend() {
    m_reconnectTimer.stop();
    m_uptimeTimer.stop();
    m_eventSocket.abort();
}

QString Backend::resolveSocketPath(const QString &overridePath) {
    if (!overridePath.isEmpty())
        return overridePath;
    if (const QString env = qEnvironmentVariable("VORTEX_SOCK"); !env.isEmpty())
        return env;
    if (const QString env = qEnvironmentVariable("VORTEX_SOCKET"); !env.isEmpty())
        return env;
    const QString xdg = qEnvironmentVariable("XDG_RUNTIME_DIR");
    if (!xdg.isEmpty()) {
        const QString userSock = xdg + QStringLiteral("/vortex.sock");
        if (QFileInfo::exists(userSock))
            return userSock;
    }
    const QString sysSock = QStringLiteral("/run/vortex/vortex.sock");
    if (QFileInfo::exists(sysSock))
        return sysSock;
    return xdg.isEmpty() ? sysSock : xdg + QStringLiteral("/vortex.sock");
}

QString Backend::detectCountryFlag(const QString &name) {
    const QString trimmed = name.trimmed();
    if (trimmed.size() >= 4) {
        // Regional indicator symbols are surrogate pairs in UTF-16 (0xD83C 0xDDE6..0xDDFF)
        if (trimmed[0].unicode() == 0xD83C && trimmed[1].unicode() >= 0xDDE6 && trimmed[1].unicode() <= 0xDDFF
            && trimmed[2].unicode() == 0xD83C && trimmed[3].unicode() >= 0xDDE6 && trimmed[3].unicode() <= 0xDDFF) {
            return trimmed.left(4);
        }
    }
    const QString lower = trimmed.toLower();
    static const QRegularExpression sep(QStringLiteral("[^a-z0-9]+"));
    const QStringList rawTokens = lower.split(sep, Qt::SkipEmptyParts);
    QSet<QString> tokens;
    for (const QString &t : rawTokens) {
        tokens.insert(t);
        QString alpha = t;
        while (!alpha.isEmpty() && alpha.back().isDigit())
            alpha.chop(1);
        if (!alpha.isEmpty())
            tokens.insert(alpha);
    }

    auto hasCode = [&](const QString &c) { return tokens.contains(c); };
    if (lower.contains("germany") || lower.contains("frankfurt") || lower.contains("berlin") || hasCode("de"))
        return QStringLiteral("🇩🇪");
    if (lower.contains("united states") || lower.contains("america") || lower.contains("new york")
        || lower.contains("los angeles") || lower.contains("dallas") || lower.contains("miami")
        || lower.contains("seattle") || hasCode("us") || hasCode("usa"))
        return QStringLiteral("🇺🇸");
    if (lower.contains("netherlands") || lower.contains("amsterdam") || hasCode("nl"))
        return QStringLiteral("🇳🇱");
    if (lower.contains("france") || lower.contains("paris") || hasCode("fr"))
        return QStringLiteral("🇫🇷");
    if (lower.contains("united kingdom") || lower.contains("london") || hasCode("uk") || hasCode("gb"))
        return QStringLiteral("🇬🇧");
    if (lower.contains("turkey") || lower.contains("istanbul") || hasCode("tr"))
        return QStringLiteral("🇹🇷");
    if (lower.contains("singapore") || hasCode("sg"))
        return QStringLiteral("🇸🇬");
    if (lower.contains("japan") || lower.contains("tokyo") || lower.contains("osaka") || hasCode("jp"))
        return QStringLiteral("🇯🇵");
    if (lower.contains("canada") || lower.contains("toronto") || hasCode("ca"))
        return QStringLiteral("🇨🇦");
    if (lower.contains("finland") || lower.contains("helsinki") || hasCode("fi"))
        return QStringLiteral("🇫🇮");
    if (lower.contains("sweden") || lower.contains("stockholm") || hasCode("se"))
        return QStringLiteral("🇸🇪");
    if (lower.contains("switzerland") || lower.contains("zurich") || hasCode("ch"))
        return QStringLiteral("🇨🇭");
    if (lower.contains("dubai") || hasCode("ae") || hasCode("uae"))
        return QStringLiteral("🇦🇪");
    if (lower.contains("iran") || lower.contains("tehran") || hasCode("ir"))
        return QStringLiteral("🇮🇷");
    if (lower.contains("poland") || lower.contains("warsaw") || hasCode("pl"))
        return QStringLiteral("🇵🇱");
    if (lower.contains("hong kong") || hasCode("hk"))
        return QStringLiteral("🇭🇰");
    if (lower.contains("korea") || lower.contains("seoul") || hasCode("kr"))
        return QStringLiteral("🇰🇷");
    return QStringLiteral("🌐");
}

QString Backend::formatBytes(double bytes) {
    static const char *kUnits[] = {"B", "KB", "MB", "GB", "TB"};
    int i = 0;
    double v = std::max(0.0, bytes);
    while (v >= 1024.0 && i < 4) {
        v /= 1024.0;
        ++i;
    }
    if (i == 0)
        return QString::number(static_cast<qint64>(v)) + QStringLiteral(" B");
    return QString::number(v, 'f', 1) + QStringLiteral(" ") + kUnits[i];
}

QString Backend::formatRate(double bytesPerSec) {
    return formatBytes(bytesPerSec) + QStringLiteral("/s");
}

QString Backend::formatDuration(qint64 secs) {
    const qint64 s = std::max<qint64>(0, secs);
    return QStringLiteral("%1:%2:%3")
        .arg(s / 3600, 2, 10, QLatin1Char('0'))
        .arg((s % 3600) / 60, 2, 10, QLatin1Char('0'))
        .arg(s % 60, 2, 10, QLatin1Char('0'));
}

QByteArray Backend::encodeFrame(const QJsonObject &obj) {
    const QByteArray payload = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    QByteArray frame(4 + payload.size(), Qt::Uninitialized);
    qToBigEndian(static_cast<quint32>(payload.size()), reinterpret_cast<uchar *>(frame.data()));
    std::memcpy(frame.data() + 4, payload.constData(), static_cast<size_t>(payload.size()));
    return frame;
}

void Backend::connectEventStream() {
    if (m_demoMode)
        return;
    if (m_eventSocket.state() != QLocalSocket::UnconnectedState)
        return;
    m_eventBuffer.clear();
    m_eventSocket.connectToServer(m_socketPath);
}

void Backend::onEventSocketReadyRead() {
    m_eventBuffer.append(m_eventSocket.readAll());
    while (m_eventBuffer.size() >= 4) {
        const quint32 len = qFromBigEndian<quint32>(
            reinterpret_cast<const uchar *>(m_eventBuffer.constData()));
        if (len == 0 || len > kMaxFrameSize) {
            m_eventSocket.disconnectFromServer();
            m_eventBuffer.clear();
            return;
        }
        if (m_eventBuffer.size() < static_cast<qsizetype>(4 + len))
            return;
        const QByteArray body = m_eventBuffer.mid(4, static_cast<qsizetype>(len));
        m_eventBuffer.remove(0, static_cast<qsizetype>(4 + len));
        const QJsonDocument doc = QJsonDocument::fromJson(body);
        if (doc.isObject())
            handleDaemonEvent(doc.object());
    }
}

void Backend::handleDaemonEvent(const QJsonObject &ev) {
    const QString eventType = ev.value("event").toString();
    const QJsonValue data = ev.value("data");
    if (eventType == "StatusChanged" && data.isObject()) {
        applyStatusJson(data.toObject());
    } else if (eventType == "TrafficStats" && data.isObject()) {
        const QJsonObject d = data.toObject();
        m_rxBytesSec = d.value("rx_bytes_sec").toDouble();
        m_txBytesSec = d.value("tx_bytes_sec").toDouble();
        m_totalRx = d.value("total_rx").toDouble();
        m_totalTx = d.value("total_tx").toDouble();
        m_rxPeak = std::max(m_rxPeak, m_rxBytesSec);
        m_txPeak = std::max(m_txPeak, m_txBytesSec);
        m_rxHistory.append(m_rxBytesSec);
        m_txHistory.append(m_txBytesSec);
        while (m_rxHistory.size() > kMaxChartSamples)
            m_rxHistory.removeFirst();
        while (m_txHistory.size() > kMaxChartSamples)
            m_txHistory.removeFirst();
        emit telemetryChanged();
    } else if (eventType == "ProbeCompleted" && data.isObject()) {
        const QJsonObject d = data.toObject();
        const QString id = d.value("profile_id").toString();
        m_probingIds.remove(id);
        if (d.value("rtt_ms").isNull() || !d.contains("rtt_ms")) {
            m_rttById[id] = -1;
        } else {
            const int ms = d.value("rtt_ms").toInt();
            m_rttById[id] = ms;
            if (id == m_activeId)
                recordRttSample(ms);
        }
        rebuildFilteredProfiles();
    } else if (eventType == "LogLine") {
        if (!m_logsPaused) {
            m_logs.append(data.toString());
            while (m_logs.size() > kMaxLogs)
                m_logs.removeFirst();
            emit logsChanged();
        }
    } else if (eventType == "ShieldChanged" && data.isObject()) {
        m_shieldArmed = data.toObject().value("armed").toBool();
        emit statusChanged();
    } else if (eventType == "FailoverTriggered" && data.isObject()) {
        const QJsonObject d = data.toObject();
        showToast(QStringLiteral("Failover → %1 (%2)")
                      .arg(d.value("to_id").toString(), d.value("reason").toString()),
                  false);
    } else if (eventType == "RoutingReloaded") {
        sendRequest(QJsonObject{{"action", "GetRulesConfig"}}, [this](const QJsonObject &resp, const QString &err) {
            if (err.isEmpty() && resp.value("status").toString() == "RulesConfig")
                applyRulesJson(resp.value("payload").toObject());
        });
    }
}

void Backend::sendRequest(const QJsonObject &req, ReplyCallback cb, int timeoutMs) {
    auto *sock = new QLocalSocket(this);
    auto *buf = new QByteArray();
    auto *timer = new QTimer(sock);
    timer->setSingleShot(true);
    timer->setInterval(timeoutMs);

    auto finish = [sock, buf, timer, cb = std::move(cb)](const QJsonObject &resp, const QString &err) mutable {
        if (!cb)
            return;
        auto fn = std::move(cb);
        cb = nullptr;
        timer->stop();
        sock->abort();
        delete buf;
        sock->deleteLater();
        fn(resp, err);
    };

    auto sharedFinish = std::make_shared<decltype(finish)>(std::move(finish));

    connect(timer, &QTimer::timeout, sock, [sharedFinish] {
        (*sharedFinish)(QJsonObject{}, QStringLiteral("Request timed out"));
    });
    connect(sock, &QLocalSocket::connected, sock, [sock, req] {
        sock->write(encodeFrame(req));
        sock->flush();
    });
    connect(sock, &QLocalSocket::readyRead, sock, [sock, buf, sharedFinish] {
        buf->append(sock->readAll());
        if (buf->size() < 4)
            return;
        const quint32 len = qFromBigEndian<quint32>(reinterpret_cast<const uchar *>(buf->constData()));
        if (len == 0 || len > kMaxFrameSize) {
            (*sharedFinish)(QJsonObject{}, QStringLiteral("Invalid IPC frame length"));
            return;
        }
        if (buf->size() < static_cast<qsizetype>(4 + len))
            return;
        const QByteArray body = buf->mid(4, static_cast<qsizetype>(len));
        const QJsonDocument doc = QJsonDocument::fromJson(body);
        if (!doc.isObject()) {
            (*sharedFinish)(QJsonObject{}, QStringLiteral("Malformed IPC JSON response"));
            return;
        }
        (*sharedFinish)(doc.object(), {});
    });
    connect(sock, &QLocalSocket::errorOccurred, sock, [sock, sharedFinish](QLocalSocket::LocalSocketError) {
        (*sharedFinish)(QJsonObject{}, sock->errorString());
    });

    timer->start();
    sock->connectToServer(m_socketPath);
}

void Backend::applyStatusJson(const QJsonObject &st) {
    const QString prevId = m_activeId;
    m_connected = st.value("connected").toBool();
    m_uptimeSecs = st.value("uptime_secs").toInteger();
    m_iface = st.value("iface").toString();
    m_exitIp = st.value("exit_ip").toString();
    m_shieldArmed = st.value("shield_armed").toBool();
    m_operationalMode = st.value("mode").toString(QStringLiteral("tunnel"));
    m_selectionMode = st.value("selection_mode").toString(QStringLiteral("Manual"));
    m_activeBackend = st.value("backend").toString();
    if (st.contains("singbox_version") && !st.value("singbox_version").isNull())
        m_singboxVersion = st.value("singbox_version").toString();
    if (st.contains("xray_version") && !st.value("xray_version").isNull())
        m_xrayVersion = st.value("xray_version").toString();

    if (m_connected && st.value("active_profile").isObject()) {
        const QJsonObject ap = st.value("active_profile").toObject();
        m_activeId = ap.value("id").toString();
        m_activeName = ap.value("name").toString();
        m_activeFlag = detectCountryFlag(m_activeName);
        m_activeKind = kindTag(ap.value("kind").toString());
        m_activeServer = st.value("server_endpoint").toString(ap.value("server").toString());
        const QString tr = ap.value("transport").toString();
        const QString sec = ap.value("security").toString();
        m_activeTransport = displayTransport(tr, sec);
        m_activeSecurity = displaySecurity(sec, ap.value("tls_version").toString());
        if (!m_uptimeTimer.isActive())
            m_uptimeTimer.start();
        if (!prevId.isEmpty() && prevId != m_activeId) {
            m_rxPeak = 0.0;
            m_txPeak = 0.0;
            m_rxHistory.clear();
            m_txHistory.clear();
            m_rttHistory.clear();
            emit telemetryChanged();
        }
    } else {
        m_activeId.clear();
        m_activeName.clear();
        m_activeFlag.clear();
        m_activeKind.clear();
        m_activeServer.clear();
        m_activeTransport.clear();
        m_activeSecurity.clear();
        m_uptimeTimer.stop();
    }
    emit statusChanged();
    emit uptimeChanged();
    rebuildFilteredProfiles();
}

void Backend::applyProfilesJson(const QJsonArray &arr) {
    m_rawProfiles.clear();
    for (const QJsonValue &v : arr) {
        if (!v.isObject())
            continue;
        const QJsonObject o = v.toObject();
        const QString name = o.value("name").toString();
        const QString tr = o.value("transport").toString();
        const QString sec = o.value("security").toString();
        QVariantMap item;
        item["id"] = o.value("id").toString();
        item["name"] = name;
        item["flag"] = detectCountryFlag(name);
        item["kind"] = kindTag(o.value("kind").toString());
        item["server"] = o.value("server").toString();
        item["transportRaw"] = tr;
        item["transport"] = displayTransport(tr, sec);
        item["security"] = displaySecurity(sec, o.value("tls_version").toString());
        item["warnUnencrypted"] = (sec.toLower() == "none");
        item["engine"] = o.value("engine").toString(QStringLiteral("auto"));
        m_rawProfiles.append(item);
    }
    rebuildFilteredProfiles();
}

void Backend::applyFlowsJson(const QJsonArray &arr) {
    m_rawFlows.clear();
    int tcp = 0;
    int udp = 0;
    for (const QJsonValue &v : arr) {
        if (!v.isObject())
            continue;
        const QJsonObject o = v.toObject();
        const QString net = o.value("network").toString().toUpper();
        if (net == "TCP")
            ++tcp;
        else if (net == "UDP")
            ++udp;
        const double up = o.value("upload").toDouble();
        const double dn = o.value("download").toDouble();
        const QString host = o.value("host").toString();
        const QString dest = o.value("destination").toString();
        QVariantMap fl;
        fl["id"] = o.value("id").toString();
        fl["network"] = net;
        fl["host"] = host.isEmpty() ? dest : host;
        fl["destination"] = dest;
        fl["source"] = o.value("source").toString();
        fl["port"] = extractPort(dest.isEmpty() ? host : dest);
        fl["process"] = o.value("process").toString(QStringLiteral("—"));
        fl["upload"] = up;
        fl["download"] = dn;
        fl["trafficText"] = (up > 0 || dn > 0)
                                ? QStringLiteral("↓%1 ↑%2").arg(formatBytes(dn), formatBytes(up))
                                : QStringLiteral("live");
        m_rawFlows.append(fl);
    }
    m_tcpFlowCount = tcp;
    m_udpFlowCount = udp;
    const int tot = tcp + udp;
    m_tcpFlowRatio = tot > 0 ? static_cast<double>(tcp) / static_cast<double>(tot) : 0.5;
    rebuildFilteredFlows();
}

void Backend::applyRulesJson(const QJsonObject &cfg) {
    m_rawRulesConfig = cfg;
    const QJsonObject pr = cfg.value("presets").toObject();
    m_routingPresets = QVariantMap{
        {"bypass_lan", pr.value("bypass_lan").toBool(true)},
        {"block_ads", pr.value("block_ads").toBool(true)},
        {"direct_domestic", pr.value("direct_domestic").toBool(false)},
        {"proxy_all", pr.value("proxy_all").toBool(true)},
        {"tls_fragment", pr.value("tls_fragment").toBool(false)},
        {"ipv6", pr.value("ipv6").toBool(false)},
        {"fake_dns", pr.value("fake_dns").toBool(false)},
        {"dns_remote", pr.value("dns_remote").toString(QStringLiteral("1.1.1.1"))},
        {"tun_mtu", pr.value("tun_mtu").toInt(1400)},
    };
    m_customRules.clear();
    const QJsonArray rules = cfg.value("custom_rules").toArray();
    for (const QJsonValue &rv : rules) {
        if (!rv.isObject())
            continue;
        const QJsonObject r = rv.toObject();
        QStringList matchers;
        for (const QJsonValue &d : r.value("domains").toArray()) {
            const QJsonObject dm = d.toObject();
            matchers << dm.value("value").toString();
        }
        for (const QJsonValue &ip : r.value("ip_cidrs").toArray())
            matchers << ip.toString();
        for (const QJsonValue &proc : r.value("process_names").toArray())
            matchers << (QStringLiteral("app:") + proc.toString());

        QVariantMap item;
        item["id"] = r.value("id").toString();
        item["action"] = r.value("action").toString(QStringLiteral("proxy")).toUpper();
        item["enabled"] = r.value("enabled").toBool(true);
        item["description"] = r.value("description").toString();
        item["matchers"] = matchers.join(QStringLiteral(", "));
        m_customRules.append(item);
    }
    emit rulesChanged();
}

void Backend::applySubsJson(const QJsonArray &arr) {
    m_subscriptions.clear();
    for (const QJsonValue &v : arr) {
        if (!v.isObject())
            continue;
        const QJsonObject s = v.toObject();
        const double up = s.value("upload_bytes").toDouble(0.0);
        const double dn = s.value("download_bytes").toDouble(0.0);
        const double tot = s.value("total_bytes").toDouble(0.0);
        const double used = up + dn;
        const double ratio = tot > 0.0 ? std::clamp(used / tot, 0.0, 1.0) : 0.0;
        QVariantMap item;
        item["id"] = s.value("id").toString();
        item["name"] = s.value("name").toString();
        item["url"] = s.value("url").toString();
        item["count"] = s.value("count").toInt();
        item["updatedText"] = formatTimeAgo(s.value("updated").toInteger(0));
        item["quotaRatio"] = ratio;
        item["hasQuota"] = (tot > 0.0);
        item["quotaText"] = tot > 0.0
                                ? QStringLiteral("%1 / %2 (%3%)")
                                      .arg(formatBytes(used), formatBytes(tot))
                                      .arg(qRound(ratio * 100.0))
                                : QStringLiteral("—");
        item["error"] = s.value("error").toString();
        m_subscriptions.append(item);
    }
    emit subsChanged();
}

void Backend::applyHistoryJson(const QJsonObject &hist) {
    const double totRx = hist.value("total_rx").toDouble();
    const double totTx = hist.value("total_tx").toDouble();

    struct NodeSum {
        QString name;
        double rx = 0.0;
        double tx = 0.0;
    };
    QHash<QString, NodeSum> sums;
    for (const QJsonValue &sv : hist.value("samples").toArray()) {
        const QJsonObject s = sv.toObject();
        const QString name = s.value("profile_name").toString(QStringLiteral("Unknown"));
        auto &entry = sums[name];
        entry.name = name;
        entry.rx += s.value("rx_bytes").toDouble();
        entry.tx += s.value("tx_bytes").toDouble();
    }
    QList<NodeSum> sorted = sums.values();
    std::sort(sorted.begin(), sorted.end(), [](const NodeSum &a, const NodeSum &b) {
        return (a.rx + a.tx) > (b.rx + b.tx);
    });
    const double maxTot = sorted.isEmpty() ? 1.0 : std::max(1.0, sorted.first().rx + sorted.first().tx);
    QVariantList topNodes;
    for (int i = 0; i < std::min<int>(6, sorted.size()); ++i) {
        const auto &n = sorted[i];
        topNodes.append(QVariantMap{
            {"name", n.name},
            {"rxText", formatBytes(n.rx)},
            {"txText", formatBytes(n.tx)},
            {"ratio", std::clamp((n.rx + n.tx) / maxTot, 0.0, 1.0)},
        });
    }
    m_analytics = QVariantMap{
        {"totalRxText", formatBytes(totRx)},
        {"totalTxText", formatBytes(totTx)},
        {"topNodes", topNodes},
    };
    emit diagnosticsChanged();
}

void Backend::rebuildFilteredProfiles() {
    const QString q = m_searchQuery.trimmed().toLower();
    QVariantList out;
    for (const QVariant &pv : m_rawProfiles) {
        QVariantMap item = pv.toMap();
        const QString id = item["id"].toString();
        const QString trRaw = item["transportRaw"].toString();
        if (m_transportFilter == "tcp" && !isTcpTransport(trRaw))
            continue;
        if (m_transportFilter == "udp" && !isUdpTransport(trRaw))
            continue;
        if (!q.isEmpty()) {
            const bool match = item["name"].toString().toLower().contains(q)
                               || item["kind"].toString().toLower().contains(q)
                               || item["server"].toString().toLower().contains(q)
                               || item["transport"].toString().toLower().contains(q)
                               || item["security"].toString().toLower().contains(q);
            if (!match)
                continue;
        }
        item["active"] = (m_connected && id == m_activeId);
        item["probing"] = m_probingIds.contains(id);
        item["rttMs"] = m_rttById.contains(id) ? m_rttById.value(id) : -2; // -2 = untested, -1 = timeout
        out.append(item);
    }

    std::sort(out.begin(), out.end(), [this](const QVariant &a, const QVariant &b) {
        const QVariantMap ma = a.toMap();
        const QVariantMap mb = b.toMap();
        if (m_sortMode == "latency") {
            auto rank = [](int rtt) -> std::pair<int, int> {
                if (rtt >= 0)
                    return {0, rtt};
                if (rtt == -2)
                    return {1, 0};
                return {2, 0};
            };
            const auto ra = rank(ma["rttMs"].toInt());
            const auto rb = rank(mb["rttMs"].toInt());
            if (ra != rb)
                return ra < rb;
        } else if (m_sortMode == "transport") {
            const QString ta = ma["transport"].toString();
            const QString tb = mb["transport"].toString();
            if (ta != tb)
                return ta < tb;
        }
        return ma["name"].toString().toLower() < mb["name"].toString().toLower();
    });

    m_filteredProfiles = out;
    emit profilesChanged();
}

void Backend::rebuildFilteredFlows() {
    QVariantList out;
    for (const QVariant &fv : m_rawFlows) {
        const QVariantMap fl = fv.toMap();
        const QString net = fl["network"].toString().toLower();
        if (m_flowsFilter == "tcp" && net != "tcp")
            continue;
        if (m_flowsFilter == "udp" && net != "udp")
            continue;
        out.append(fl);
    }
    m_filteredFlows = out;
    emit flowsChanged();
}

void Backend::recordRttSample(int ms) {
    m_currentRttMs = ms;
    m_rttHistory.append(ms);
    while (m_rttHistory.size() > kMaxChartSamples)
        m_rttHistory.removeFirst();
    int lo = ms;
    int hi = ms;
    for (const QVariant &v : m_rttHistory) {
        const int x = v.toInt();
        lo = std::min(lo, x);
        hi = std::max(hi, x);
    }
    m_minRttMs = lo;
    m_maxRttMs = hi;
    m_jitterMs = (hi - lo) / 2;
    emit telemetryChanged();
}

void Backend::setBusy(bool active, const QString &code) {
    if (m_busy == active && m_busyCode == code)
        return;
    m_busy = active;
    m_busyCode = code;
    emit busyChanged();
}

void Backend::showToast(const QString &message, bool ok) {
    m_toastMessage = message;
    m_toastOk = ok;
    m_toastVisible = true;
    emit toastChanged();
    m_toastTimer.start();
}

void Backend::dismissToast() {
    if (!m_toastVisible)
        return;
    m_toastVisible = false;
    emit toastChanged();
}

void Backend::refreshAll() {
    if (m_demoMode)
        return;
    sendRequest(QJsonObject{{"action", "GetStatus"}}, [this](const QJsonObject &resp, const QString &err) {
        if (!err.isEmpty()) {
            m_daemonOnline = false;
            emit statusChanged();
            return;
        }
        m_daemonOnline = true;
        if (resp.value("status").toString() == "Status")
            applyStatusJson(resp.value("payload").toObject());
    });
    sendRequest(QJsonObject{{"action", "GetProfiles"}}, [this](const QJsonObject &resp, const QString &err) {
        if (err.isEmpty() && resp.value("status").toString() == "Profiles")
            applyProfilesJson(resp.value("payload").toArray());
    });
    sendRequest(QJsonObject{{"action", "GetSubs"}}, [this](const QJsonObject &resp, const QString &err) {
        if (err.isEmpty() && resp.value("status").toString() == "Subs")
            applySubsJson(resp.value("payload").toArray());
    });
    sendRequest(QJsonObject{{"action", "GetRulesConfig"}}, [this](const QJsonObject &resp, const QString &err) {
        if (err.isEmpty() && resp.value("status").toString() == "RulesConfig")
            applyRulesJson(resp.value("payload").toObject());
    });
    sendRequest(QJsonObject{{"action", "GetFlows"}}, [this](const QJsonObject &resp, const QString &err) {
        if (err.isEmpty() && resp.value("status").toString() == "Flows")
            applyFlowsJson(resp.value("payload").toArray());
    });
    sendRequest(QJsonObject{{"action", "GetLogs"}, {"payload", QJsonObject{{"lines", 150}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (err.isEmpty() && resp.value("status").toString() == "Logs") {
                        m_logs.clear();
                        for (const QJsonValue &lv : resp.value("payload").toArray())
                            m_logs.append(lv.toString());
                        emit logsChanged();
                    }
                });
    sendRequest(QJsonObject{{"action", "GetHistory"}}, [this](const QJsonObject &resp, const QString &err) {
        if (err.isEmpty() && resp.value("status").toString() == "History")
            applyHistoryJson(resp.value("payload").toObject());
    });
    runCoreDoctor();
}

void Backend::startDaemon() {
    auto *proc = new QProcess(this);
    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this, proc](int code, QProcess::ExitStatus) {
                proc->deleteLater();
                if (code == 0) {
                    showToast(QStringLiteral("vortexd started"), true);
                    QTimer::singleShot(400, this, &Backend::connectEventStream);
                } else {
                    showToast(QStringLiteral("Failed to start vortexd.service"), false);
                }
            });
    proc->start(QStringLiteral("systemctl"), {QStringLiteral("--user"), QStringLiteral("start"), QStringLiteral("vortexd.service")});
}

void Backend::toggleConnection(const QString &preferredProfileId) {
    if (m_connected) {
        disconnectTunnel();
    } else if (!preferredProfileId.isEmpty()) {
        connectProfile(preferredProfileId);
    } else if (!m_filteredProfiles.isEmpty()) {
        connectProfile(m_filteredProfiles.first().toMap().value("id").toString());
    } else {
        showToast(QStringLiteral("Import a profile first"), false);
    }
}

void Backend::connectProfile(const QString &profileId) {
    if (profileId.isEmpty())
        return;
    if (m_demoMode) {
        for (const QVariant &v : m_rawProfiles) {
            const QVariantMap p = v.toMap();
            if (p["id"].toString() == profileId) {
                m_connected = true;
                m_activeId = profileId;
                m_activeName = p["name"].toString();
                m_activeFlag = p["flag"].toString();
                m_activeKind = p["kind"].toString();
                m_activeServer = p["server"].toString();
                m_activeTransport = p["transport"].toString();
                m_activeSecurity = p["security"].toString();
                m_uptimeSecs = 1;
                if (!m_uptimeTimer.isActive())
                    m_uptimeTimer.start();
                emit statusChanged();
                emit uptimeChanged();
                rebuildFilteredProfiles();
                showToast(QStringLiteral("Connected to %1").arg(m_activeName), true);
                return;
            }
        }
        return;
    }
    setBusy(true, QStringLiteral("connecting"));
    sendRequest(QJsonObject{{"action", "Connect"}, {"payload", QJsonObject{{"profile_id", profileId}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    setBusy(false);
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    const QString st = resp.value("status").toString();
                    if (st == "Status") {
                        applyStatusJson(resp.value("payload").toObject());
                        showToast(QStringLiteral("Connected to %1").arg(m_activeName), true);
                    } else if (st == "Error") {
                        showToast(resp.value("payload").toString(), false);
                    }
                },
                45000);
}

void Backend::disconnectTunnel() {
    if (m_demoMode) {
        m_connected = false;
        m_activeId.clear();
        m_uptimeTimer.stop();
        emit statusChanged();
        rebuildFilteredProfiles();
        showToast(QStringLiteral("Disconnected"), true);
        return;
    }
    setBusy(true, QStringLiteral("disconnecting"));
    sendRequest(QJsonObject{{"action", "Disconnect"}},
                [this](const QJsonObject &resp, const QString &err) {
                    setBusy(false);
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Status")
                        applyStatusJson(resp.value("payload").toObject());
                    else if (resp.value("status").toString() == "Error")
                        showToast(resp.value("payload").toString(), false);
                    else {
                        m_connected = false;
                        m_activeId.clear();
                        m_uptimeTimer.stop();
                        emit statusChanged();
                        rebuildFilteredProfiles();
                    }
                });
}

void Backend::reconnectTunnel() {
    if (!m_activeId.isEmpty())
        connectProfile(m_activeId);
}

void Backend::toggleShield() {
    if (m_demoMode) {
        m_shieldArmed = !m_shieldArmed;
        emit statusChanged();
        showToast(m_shieldArmed ? QStringLiteral("Kill-switch shield armed") : QStringLiteral("Kill-switch shield off"),
                  m_shieldArmed);
        return;
    }
    sendRequest(QJsonObject{{"action", "ToggleShield"}, {"payload", QJsonObject{{"enable", QJsonValue::Null}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Status") {
                        applyStatusJson(resp.value("payload").toObject());
                        showToast(m_shieldArmed ? QStringLiteral("Kill-switch shield armed")
                                                : QStringLiteral("Kill-switch shield off"),
                                  m_shieldArmed);
                    } else if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                    }
                });
}

void Backend::setMode(const QString &mode) {
    const QString m = (mode.toLower() == "proxy") ? QStringLiteral("proxy") : QStringLiteral("tunnel");
    if (m_demoMode) {
        m_operationalMode = m;
        m_iface = (m == "tunnel") ? QStringLiteral("vx0") : QStringLiteral("proxy");
        emit statusChanged();
        showToast(m == "tunnel" ? QStringLiteral("Tunnel mode (vx0)") : QStringLiteral("Proxy mode (:1080)"), true);
        return;
    }
    sendRequest(QJsonObject{{"action", "SetMode"}, {"payload", QJsonObject{{"mode", m}}}},
                [this, m](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                        return;
                    }
                    m_operationalMode = m;
                    emit statusChanged();
                    showToast(m == "tunnel" ? QStringLiteral("Switched to Tunnel mode (vx0)")
                                            : QStringLiteral("Switched to Proxy mode (127.0.0.1:1080)"),
                              true);
                });
}

void Backend::setSelectionMode(const QString &mode) {
    if (m_demoMode) {
        m_selectionMode = mode;
        emit statusChanged();
        return;
    }
    sendRequest(QJsonObject{{"action", "SetSelectionMode"}, {"payload", QJsonObject{{"mode", mode}}}},
                [this, mode](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                        return;
                    }
                    m_selectionMode = mode;
                    emit statusChanged();
                    showToast(QStringLiteral("Failover: %1").arg(mode), true);
                });
}

void Backend::setSearchQuery(const QString &query) {
    if (m_searchQuery == query)
        return;
    m_searchQuery = query;
    emit filterChanged();
    rebuildFilteredProfiles();
}

void Backend::cycleTransportFilter() {
    if (m_transportFilter == "all")
        m_transportFilter = QStringLiteral("tcp");
    else if (m_transportFilter == "tcp")
        m_transportFilter = QStringLiteral("udp");
    else
        m_transportFilter = QStringLiteral("all");
    emit filterChanged();
    rebuildFilteredProfiles();
}

void Backend::cycleSortMode() {
    if (m_sortMode == "name")
        m_sortMode = QStringLiteral("latency");
    else if (m_sortMode == "latency")
        m_sortMode = QStringLiteral("transport");
    else
        m_sortMode = QStringLiteral("name");
    emit filterChanged();
    rebuildFilteredProfiles();
}

void Backend::cycleFlowsFilter() {
    if (m_flowsFilter == "all")
        m_flowsFilter = QStringLiteral("tcp");
    else if (m_flowsFilter == "tcp")
        m_flowsFilter = QStringLiteral("udp");
    else
        m_flowsFilter = QStringLiteral("all");
    rebuildFilteredFlows();
}

void Backend::importPayload(const QString &raw) {
    QString payload = raw.trimmed();
    if (payload.isEmpty())
        return;
    // Resolve local file client-side (vortexd intentionally rejects daemon-side local file reads)
    if (QFileInfo::exists(payload) && QFileInfo(payload).isFile()) {
        QFile f(payload);
        if (f.open(QIODevice::ReadOnly))
            payload = QString::fromUtf8(f.readAll());
    }
    if (m_demoMode) {
        QVariantMap item{
            {"id", QStringLiteral("imported-%1").arg(m_rawProfiles.size() + 1)},
            {"name", QStringLiteral("Imported Node #%1").arg(m_rawProfiles.size() + 1)},
            {"flag", QStringLiteral("🌐")},
            {"kind", QStringLiteral("VLESS")},
            {"server", QStringLiteral("203.0.113.99:443")},
            {"transportRaw", QStringLiteral("tcp")},
            {"transport", QStringLiteral("TCP+Reality")},
            {"security", QStringLiteral("Reality")},
            {"warnUnencrypted", false},
            {"engine", QStringLiteral("xray")},
        };
        m_rawProfiles.append(item);
        rebuildFilteredProfiles();
        showToast(QStringLiteral("Imported 1 profile"), true);
        return;
    }
    setBusy(true, QStringLiteral("importing"));
    sendRequest(QJsonObject{{"action", "AddProfile"}, {"payload", QJsonObject{{"raw", payload}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    setBusy(false);
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    const QString st = resp.value("status").toString();
                    if (st == "ProfileAdded") {
                        const int count = resp.value("payload").toObject().value("count").toInt();
                        showToast(QStringLiteral("Imported %1 profile(s)").arg(count), count > 0);
                        refreshAll();
                    } else if (st == "Error") {
                        showToast(resp.value("payload").toString(), false);
                    }
                },
                60000);
}

void Backend::pasteClipboardImport() {
    if (auto *cb = QGuiApplication::clipboard()) {
        const QString txt = cb->text().trimmed();
        if (!txt.isEmpty()) {
            importPayload(txt);
            return;
        }
    }
    showToast(QStringLiteral("Clipboard is empty"), false);
}

void Backend::removeProfile(const QString &id) {
    if (id.isEmpty())
        return;
    if (m_demoMode) {
        m_rawProfiles.erase(std::remove_if(m_rawProfiles.begin(), m_rawProfiles.end(),
                                           [&](const QVariant &v) { return v.toMap()["id"].toString() == id; }),
                            m_rawProfiles.end());
        rebuildFilteredProfiles();
        showToast(QStringLiteral("Deleted profile"), true);
        return;
    }
    sendRequest(QJsonObject{{"action", "RemoveProfile"}, {"payload", QJsonObject{{"id", id}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                        return;
                    }
                    showToast(QStringLiteral("Profile removed"), true);
                    refreshAll();
                });
}

void Backend::renameProfile(const QString &id, const QString &newName) {
    const QString trimmed = newName.trimmed();
    if (id.isEmpty() || trimmed.isEmpty())
        return;
    if (m_demoMode) {
        for (QVariant &v : m_rawProfiles) {
            QVariantMap m = v.toMap();
            if (m["id"].toString() == id) {
                m["name"] = trimmed;
                m["flag"] = detectCountryFlag(trimmed);
                v = m;
                break;
            }
        }
        rebuildFilteredProfiles();
        showToast(QStringLiteral("Renamed to %1").arg(trimmed), true);
        return;
    }
    sendRequest(QJsonObject{{"action", "RenameProfile"},
                            {"payload", QJsonObject{{"id", id}, {"new_name", trimmed}}}},
                [this, trimmed](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                        return;
                    }
                    showToast(QStringLiteral("Renamed to %1").arg(trimmed), true);
                    refreshAll();
                });
}

void Backend::probeProfile(const QString &id) {
    if (id.isEmpty())
        return;
    if (m_demoMode) {
        m_rttById[id] = 34;
        rebuildFilteredProfiles();
        return;
    }
    m_probingIds.insert(id);
    rebuildFilteredProfiles();
    sendRequest(QJsonObject{{"action", "RunProbe"}, {"payload", QJsonObject{{"profile_id", id}}}},
                [this, id](const QJsonObject &resp, const QString &err) {
                    m_probingIds.remove(id);
                    if (err.isEmpty() && resp.value("status").toString() == "Probe") {
                        for (const QJsonValue &rv : resp.value("payload").toArray()) {
                            const QJsonObject r = rv.toObject();
                            const QString pid = r.value("profile_id").toString();
                            const QJsonValue ms = r.value("real_delay_ms").isNull() ? r.value("tcp_ms") : r.value("real_delay_ms");
                            m_rttById[pid] = ms.isNull() ? -1 : ms.toInt();
                        }
                    }
                    rebuildFilteredProfiles();
                },
                60000);
}

void Backend::probeAll() {
    if (m_demoMode) {
        showToast(QStringLiteral("Probed all nodes"), true);
        return;
    }
    for (const QVariant &v : m_rawProfiles)
        m_probingIds.insert(v.toMap()["id"].toString());
    rebuildFilteredProfiles();
    sendRequest(QJsonObject{{"action", "RunProbe"}, {"payload", QJsonObject{{"profile_id", QJsonValue::Null}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    m_probingIds.clear();
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        rebuildFilteredProfiles();
                        return;
                    }
                    if (resp.value("status").toString() == "Probe") {
                        for (const QJsonValue &rv : resp.value("payload").toArray()) {
                            const QJsonObject r = rv.toObject();
                            const QString pid = r.value("profile_id").toString();
                            const QJsonValue ms = r.value("real_delay_ms").isNull() ? r.value("tcp_ms") : r.value("real_delay_ms");
                            m_rttById[pid] = ms.isNull() ? -1 : ms.toInt();
                        }
                        showToast(QStringLiteral("Latency probe completed"), true);
                    }
                    rebuildFilteredProfiles();
                },
                120000);
}

void Backend::runRecon(const QString &id) {
    if (id.isEmpty())
        return;
    m_reconReport = QVariantMap{{"ran", false}, {"running", true}};
    emit diagnosticsChanged();
    if (m_demoMode) {
        m_reconReport = QVariantMap{
            {"ran", true},
            {"running", false},
            {"nodeName", QStringLiteral("Frankfurt Reality")},
            {"kind", QStringLiteral("VLESS")},
            {"endpoint", QStringLiteral("203.0.113.14:443")},
            {"resolvedIps", QStringLiteral("203.0.113.14")},
            {"reverseDns", QStringLiteral("edge-fra01.example.net")},
            {"asnOrg", QStringLiteral("AS24940 — Hetzner Online GmbH")},
            {"location", QStringLiteral("Frankfurt, DE")},
            {"latencyText", QStringLiteral("min 32ms · avg 35ms · max 41ms (±4ms)")},
            {"tlsText", QStringLiteral("TLSv1.3 · TLS_AES_256_GCM_SHA384")},
            {"certSubject", QStringLiteral("CN=*.example.net")},
            {"certIssuer", QStringLiteral("Let's Encrypt R11")},
            {"exitIp", QStringLiteral("198.51.100.42")},
            {"exitColo", QStringLiteral("FRA")},
            {"error", QString{}},
        };
        emit diagnosticsChanged();
        return;
    }
    sendRequest(QJsonObject{{"action", "RunRecon"}, {"payload", QJsonObject{{"profile_id", id}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        m_reconReport = QVariantMap{{"ran", true}, {"running", false}, {"error", err}};
                        emit diagnosticsChanged();
                        return;
                    }
                    if (resp.value("status").toString() == "Recon") {
                        const QJsonObject r = resp.value("payload").toObject();
                        QStringList ips;
                        for (const QJsonValue &iv : r.value("resolved_ips").toArray())
                            ips << iv.toString();
                        m_reconReport = QVariantMap{
                            {"ran", true},
                            {"running", false},
                            {"nodeName", r.value("node_name").toString()},
                            {"kind", r.value("kind").toString()},
                            {"endpoint", QStringLiteral("%1:%2").arg(r.value("host").toString()).arg(r.value("port").toInt())},
                            {"resolvedIps", ips.join(QStringLiteral(", "))},
                            {"reverseDns", r.value("reverse_dns").toString(QStringLiteral("none"))},
                            {"asnOrg", QStringLiteral("%1 — %2").arg(r.value("asn").toString(QStringLiteral("N/A")),
                                                                     r.value("org").toString(QStringLiteral("Unknown")))},
                            {"location", QStringLiteral("%1, %2").arg(r.value("city").toString(QStringLiteral("?")),
                                                                      r.value("country").toString(QStringLiteral("?")))},
                            {"latencyText", QStringLiteral("min %1ms · avg %2ms · max %3ms (±%4ms)")
                                                .arg(r.value("rtt_min").toInt())
                                                .arg(r.value("rtt_avg").toInt())
                                                .arg(r.value("rtt_max").toInt())
                                                .arg(r.value("jitter").toInt())},
                            {"tlsText", QStringLiteral("%1 · %2").arg(r.value("tls_version").toString(QStringLiteral("none")),
                                                                      r.value("tls_cipher").toString(QStringLiteral("N/A")))},
                            {"certSubject", r.value("tls_cert_subject").toString(QStringLiteral("none"))},
                            {"certIssuer", r.value("tls_cert_issuer").toString(QStringLiteral("none"))},
                            {"exitIp", r.value("exit_ip").toString(QStringLiteral("unavailable"))},
                            {"exitColo", r.value("exit_colo").toString(QStringLiteral("N/A"))},
                            {"error", QString{}},
                        };
                    } else {
                        m_reconReport = QVariantMap{{"ran", true}, {"running", false}, {"error", resp.value("payload").toString()}};
                    }
                    emit diagnosticsChanged();
                },
                45000);
}

void Backend::refreshFlows() {
    if (m_demoMode)
        return;
    sendRequest(QJsonObject{{"action", "GetFlows"}}, [this](const QJsonObject &resp, const QString &err) {
        if (err.isEmpty() && resp.value("status").toString() == "Flows")
            applyFlowsJson(resp.value("payload").toArray());
    });
}

void Backend::killFlow(const QString &id) {
    if (id.isEmpty())
        return;
    if (m_demoMode) {
        m_rawFlows.erase(std::remove_if(m_rawFlows.begin(), m_rawFlows.end(),
                                        [&](const QVariant &v) { return v.toMap()["id"].toString() == id; }),
                         m_rawFlows.end());
        rebuildFilteredFlows();
        showToast(QStringLiteral("Flow closed"), true);
        return;
    }
    sendRequest(QJsonObject{{"action", "KillFlow"}, {"payload", QJsonObject{{"id", id}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                        return;
                    }
                    showToast(QStringLiteral("Connection terminated"), true);
                    refreshFlows();
                });
}

void Backend::persistRulesConfig() {
    if (m_demoMode) {
        emit rulesChanged();
        return;
    }
    sendRequest(QJsonObject{{"action", "SetRulesConfig"}, {"payload", m_rawRulesConfig}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty())
                        showToast(err, false);
                    else if (resp.value("status").toString() == "Error")
                        showToast(resp.value("payload").toString(), false);
                });
}

void Backend::togglePreset(const QString &key) {
    QJsonObject pr = m_rawRulesConfig.value("presets").toObject();
    const bool next = !m_routingPresets.value(key).toBool();
    pr.insert(key, next);
    m_rawRulesConfig.insert("presets", pr);
    m_routingPresets[key] = next;
    emit rulesChanged();
    persistRulesConfig();
}

void Backend::toggleRule(int index) {
    QJsonArray rules = m_rawRulesConfig.value("custom_rules").toArray();
    if (index < 0 || index >= rules.size())
        return;
    QJsonObject r = rules[index].toObject();
    r.insert("enabled", !r.value("enabled").toBool(true));
    rules[index] = r;
    m_rawRulesConfig.insert("custom_rules", rules);
    applyRulesJson(m_rawRulesConfig);
    persistRulesConfig();
}

void Backend::addRule(const QString &spec) {
    const QString trimmed = spec.trimmed();
    if (trimmed.isEmpty())
        return;
    QJsonObject rule;
    rule.insert("enabled", true);
    if (trimmed.startsWith("app:")) {
        const QString app = trimmed.mid(4).trimmed();
        rule.insert("id", QStringLiteral("app_%1").arg(app));
        rule.insert("action", QStringLiteral("direct"));
        rule.insert("description", QStringLiteral("Direct process %1").arg(app));
        rule.insert("process_names", QJsonArray{app});
    } else if (trimmed.startsWith("block:")) {
        const QString dom = trimmed.mid(6).trimmed();
        rule.insert("id", QStringLiteral("block_%1").arg(dom));
        rule.insert("action", QStringLiteral("block"));
        rule.insert("description", QStringLiteral("Block %1").arg(dom));
        rule.insert("domains", QJsonArray{QJsonObject{{"type", "suffix"}, {"value", dom}}});
    } else {
        const QString dom = trimmed.startsWith("direct:") ? trimmed.mid(7).trimmed() : trimmed;
        rule.insert("id", QStringLiteral("direct_%1").arg(dom));
        rule.insert("action", QStringLiteral("direct"));
        rule.insert("description", QStringLiteral("Direct %1").arg(dom));
        rule.insert("domains", QJsonArray{QJsonObject{{"type", "suffix"}, {"value", dom}}});
    }
    QJsonArray rules = m_rawRulesConfig.value("custom_rules").toArray();
    rules.append(rule);
    m_rawRulesConfig.insert("custom_rules", rules);
    applyRulesJson(m_rawRulesConfig);
    persistRulesConfig();
    showToast(QStringLiteral("Rule added: %1").arg(trimmed), true);
}

void Backend::removeRule(int index) {
    QJsonArray rules = m_rawRulesConfig.value("custom_rules").toArray();
    if (index < 0 || index >= rules.size())
        return;
    rules.removeAt(index);
    m_rawRulesConfig.insert("custom_rules", rules);
    applyRulesJson(m_rawRulesConfig);
    persistRulesConfig();
    showToast(QStringLiteral("Rule removed"), true);
}

void Backend::explainRoute(const QString &target) {
    const QString t = target.trimmed();
    if (t.isEmpty())
        return;
    if (m_demoMode) {
        m_routeExplainText = QStringLiteral("%1 → PROXY (default tunnel rule)").arg(t);
        emit rulesChanged();
        return;
    }
    sendRequest(QJsonObject{{"action", "ExplainRoute"},
                            {"payload", QJsonObject{{"target", t},
                                                    {"protocol", QJsonValue::Null},
                                                    {"port", QJsonValue::Null},
                                                    {"process", t}}}},
                [this, t](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        m_routeExplainText = err;
                    } else if (resp.value("status").toString() == "ExplainRoute") {
                        const QJsonObject p = resp.value("payload").toObject();
                        m_routeExplainText = QStringLiteral("%1 → %2 (%3)")
                                                 .arg(t, p.value("action").toString().toUpper(),
                                                      p.value("reason").toString());
                    } else {
                        m_routeExplainText = resp.value("payload").toString();
                    }
                    emit rulesChanged();
                });
}

void Backend::syncSubscription(const QString &id) {
    if (m_demoMode) {
        showToast(QStringLiteral("Subscription synced"), true);
        return;
    }
    setBusy(true, QStringLiteral("syncing"));
    sendRequest(QJsonObject{{"action", "UpdateSubscriptions"}, {"payload", QJsonObject{{"target", id}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    setBusy(false);
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "SubUpdated") {
                        const QJsonObject p = resp.value("payload").toObject();
                        showToast(QStringLiteral("Synced %1 node(s)").arg(p.value("synced_nodes").toInt()), true);
                        refreshAll();
                    } else if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                    }
                },
                120000);
}

void Backend::syncAllSubscriptions() {
    if (m_demoMode) {
        showToast(QStringLiteral("All subscriptions synced"), true);
        return;
    }
    setBusy(true, QStringLiteral("syncing"));
    sendRequest(QJsonObject{{"action", "UpdateSubscriptions"},
                            {"payload", QJsonObject{{"target", QJsonValue::Null}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    setBusy(false);
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "SubUpdated") {
                        const QJsonObject p = resp.value("payload").toObject();
                        showToast(QStringLiteral("Synced %1 node(s)").arg(p.value("synced_nodes").toInt()), true);
                        refreshAll();
                    } else if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                    }
                },
                120000);
}

void Backend::removeSubscription(const QString &id) {
    if (id.isEmpty())
        return;
    if (m_demoMode) {
        m_subscriptions.erase(std::remove_if(m_subscriptions.begin(), m_subscriptions.end(),
                                             [&](const QVariant &v) { return v.toMap()["id"].toString() == id; }),
                              m_subscriptions.end());
        emit subsChanged();
        showToast(QStringLiteral("Subscription removed"), true);
        return;
    }
    sendRequest(QJsonObject{{"action", "RemoveSub"}, {"payload", QJsonObject{{"id", id}, {"cleanup", true}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Error") {
                        showToast(resp.value("payload").toString(), false);
                        return;
                    }
                    showToast(QStringLiteral("Subscription deleted"), true);
                    refreshAll();
                });
}

void Backend::runLeakTest() {
    m_leakReport = QVariantMap{{"ran", false}, {"running", true}};
    emit diagnosticsChanged();
    if (m_demoMode) {
        m_leakReport = QVariantMap{
            {"ran", true},
            {"running", false},
            {"isSecure", true},
            {"realIp", QStringLiteral("203.0.113.5")},
            {"exitIp", QStringLiteral("198.51.100.42")},
            {"details", QStringLiteral("All perimeter checks passed — 0 leaks detected")},
            {"checks", QVariantList{
                           QVariantMap{{"name", "Exit IP Routing"}, {"passed", true}, {"details", "Traffic exits via 198.51.100.42"}},
                           QVariantMap{{"name", "DNS Leak Protection"}, {"passed", true}, {"details", "DoH via tunnel (1.1.1.1)"}},
                           QVariantMap{{"name", "IPv6 Isolation"}, {"passed", true}, {"details", "No clear-net IPv6 egress"}},
                           QVariantMap{{"name", "WebRTC / STUN"}, {"passed", true}, {"details", "STUN reflexive matches exit IP"}},
                       }},
        };
        emit diagnosticsChanged();
        return;
    }
    sendRequest(QJsonObject{{"action", "RunLeakTest"}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        m_leakReport = QVariantMap{{"ran", true}, {"running", false}, {"isSecure", false}, {"details", err}};
                        emit diagnosticsChanged();
                        return;
                    }
                    if (resp.value("status").toString() == "Leak") {
                        const QJsonObject r = resp.value("payload").toObject();
                        QVariantList checks;
                        for (const QJsonValue &cv : r.value("checks").toArray()) {
                            const QJsonObject c = cv.toObject();
                            checks.append(QVariantMap{
                                {"name", c.value("name").toString()},
                                {"passed", c.value("passed").toBool()},
                                {"details", c.value("details").toString()},
                            });
                        }
                        m_leakReport = QVariantMap{
                            {"ran", true},
                            {"running", false},
                            {"isSecure", r.value("is_secure").toBool()},
                            {"realIp", r.value("real_ip").toString()},
                            {"exitIp", r.value("exit_ip").toString()},
                            {"details", r.value("details").toString()},
                            {"checks", checks},
                        };
                    }
                    emit diagnosticsChanged();
                },
                45000);
}

void Backend::refreshBaselineIp() {
    if (m_demoMode) {
        showToast(QStringLiteral("Baseline IP captured: 203.0.113.5"), true);
        return;
    }
    sendRequest(QJsonObject{{"action", "SetBaselineIp"}, {"payload", QJsonObject{{"ip", QJsonValue::Null}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    if (resp.value("status").toString() == "Status") {
                        const QString ip = resp.value("payload").toObject().value("baseline_ip").toString();
                        showToast(ip.isEmpty() ? QStringLiteral("Baseline IP updated")
                                               : QStringLiteral("ISP baseline: %1").arg(ip),
                                  true);
                    }
                });
}

void Backend::runSpeedTest() {
    m_speedReport = QVariantMap{{"ran", false}, {"running", true}};
    emit diagnosticsChanged();
    if (m_demoMode) {
        m_speedReport = QVariantMap{
            {"ran", true},
            {"running", false},
            {"mbps", 184.6},
            {"mbs", 23.08},
            {"uploadMbps", 72.4},
            {"uploadMbs", 9.05},
            {"loadedLatencyMs", 38},
            {"bytesText", QStringLiteral("92.3 MB")},
            {"durationSecs", 4.0},
            {"tier", QStringLiteral("Gigabit / Ultra-Fast")},
        };
        emit diagnosticsChanged();
        return;
    }
    sendRequest(QJsonObject{{"action", "RunSpeedTest"}},
                [this](const QJsonObject &resp, const QString &err) {
                    if (!err.isEmpty()) {
                        m_speedReport = QVariantMap{{"ran", true}, {"running", false}, {"error", err}};
                        emit diagnosticsChanged();
                        return;
                    }
                    if (resp.value("status").toString() == "Speed") {
                        const QJsonObject s = resp.value("payload").toObject();
                        const double mbps = s.value("mbps").toDouble();
                        const QString tier = mbps >= 100.0 ? QStringLiteral("Gigabit / Ultra-Fast")
                                             : mbps >= 50.0 ? QStringLiteral("High Speed")
                                             : mbps >= 15.0 ? QStringLiteral("Standard Broadband")
                                                            : QStringLiteral("Congested");
                        m_speedReport = QVariantMap{
                            {"ran", true},
                            {"running", false},
                            {"mbps", mbps},
                            {"mbs", s.value("mbs").toDouble()},
                            {"uploadMbps", s.value("upload_mbps").toDouble(-1.0)},
                            {"uploadMbs", s.value("upload_mbs").toDouble(-1.0)},
                            {"loadedLatencyMs", s.value("loaded_latency_ms").toInt(-1)},
                            {"bytesText", formatBytes(s.value("bytes").toDouble())},
                            {"durationSecs", s.value("duration_secs").toDouble()},
                            {"tier", tier},
                        };
                    } else {
                        m_speedReport = QVariantMap{{"ran", true}, {"running", false}, {"error", resp.value("payload").toString()}};
                    }
                    emit diagnosticsChanged();
                },
                120000);
}

void Backend::runCoreDoctor() {
    if (m_demoMode)
        return;
    sendRequest(QJsonObject{{"action", "CoreDoctor"}}, [this](const QJsonObject &resp, const QString &err) {
        if (!err.isEmpty() || resp.value("status").toString() != "CoreDoctor")
            return;
        const QJsonObject p = resp.value("payload").toObject();
        QStringList issues;
        for (const QJsonValue &iv : p.value("issues").toArray())
            issues << iv.toString();
        m_coreDoctor = QVariantMap{
            {"healthy", p.value("healthy").toBool()},
            {"singboxVersion", p.value("singbox_version").toString(QStringLiteral("missing"))},
            {"singboxPath", p.value("singbox_path").toString(QStringLiteral("—"))},
            {"xrayVersion", p.value("xray_version").toString(QStringLiteral("missing"))},
            {"xrayPath", p.value("xray_path").toString(QStringLiteral("—"))},
            {"issues", issues},
        };
        emit diagnosticsChanged();
    });
}

void Backend::updateXrayCore() {
    if (m_demoMode) {
        showToast(QStringLiteral("Xray-core is up to date"), true);
        return;
    }
    setBusy(true, QStringLiteral("updating"));
    sendRequest(QJsonObject{{"action", "CoreUpdate"}, {"payload", QJsonObject{{"target", "xray"}}}},
                [this](const QJsonObject &resp, const QString &err) {
                    setBusy(false);
                    if (!err.isEmpty()) {
                        showToast(err, false);
                        return;
                    }
                    const QJsonObject p = resp.value("payload").toObject();
                    showToast(p.value("message").toString(QStringLiteral("Core update complete")),
                              p.value("ok").toBool(true));
                    runCoreDoctor();
                },
                120000);
}

void Backend::toggleLogsPaused() {
    m_logsPaused = !m_logsPaused;
    emit logsChanged();
}

void Backend::clearLogs() {
    m_logs.clear();
    emit logsChanged();
}

void Backend::copyText(const QString &text) {
    if (auto *cb = QGuiApplication::clipboard()) {
        cb->setText(text);
        showToast(QStringLiteral("Copied to clipboard"), true);
    }
}

void Backend::loadDemoDataset() {
    m_daemonOnline = true;
    m_connected = true;
    m_activeId = QStringLiteral("fra-reality");
    m_activeName = QStringLiteral("Frankfurt Reality Vision");
    m_activeFlag = QStringLiteral("🇩🇪");
    m_activeKind = QStringLiteral("VLESS");
    m_activeServer = QStringLiteral("203.0.113.14:443");
    m_activeTransport = QStringLiteral("TCP+Reality");
    m_activeSecurity = QStringLiteral("Reality");
    m_activeBackend = QStringLiteral("sing-box+xray");
    m_iface = QStringLiteral("vx0");
    m_exitIp = QStringLiteral("198.51.100.42");
    m_uptimeSecs = 4472;
    m_shieldArmed = true;
    m_operationalMode = QStringLiteral("tunnel");
    m_selectionMode = QStringLiteral("AutoBest");
    m_singboxVersion = QStringLiteral("1.14.7");
    m_xrayVersion = QStringLiteral("v26.9.30");

    m_rxBytesSec = 4820000.0;
    m_txBytesSec = 680000.0;
    m_rxPeak = 11400000.0;
    m_txPeak = 1920000.0;
    m_totalRx = 892400000.0;
    m_totalTx = 148200000.0;
    m_rxHistory = {420000, 980000, 1450000, 2100000, 3900000, 6200000, 5400000, 7100000, 8800000, 11400000,
                   9200000, 6400000, 4100000, 3200000, 4800000, 5900000, 7300000, 6100000, 5200000, 4820000};
    m_txHistory = {120000, 260000, 310000, 540000, 780000, 1200000, 940000, 1450000, 1920000, 1300000,
                   890000, 720000, 610000, 580000, 820000, 960000, 1050000, 780000, 710000, 680000};
    m_rttHistory = {36, 38, 35, 34, 41, 39, 37, 35, 36, 33, 35, 42, 38, 36, 35, 34, 37, 36, 35, 35};
    m_currentRttMs = 35;
    m_minRttMs = 33;
    m_maxRttMs = 42;
    m_jitterMs = 4;

    m_rawProfiles = {
        QVariantMap{{"id", "fra-reality"}, {"name", "Frankfurt Reality Vision"}, {"flag", "🇩🇪"}, {"kind", "VLESS"},
                    {"server", "203.0.113.14:443"}, {"transportRaw", "tcp"}, {"transport", "TCP+Reality"},
                    {"security", "Reality"}, {"warnUnencrypted", false}, {"engine", "xray"}},
        QVariantMap{{"id", "ams-hy2"}, {"name", "Amsterdam Hysteria2"}, {"flag", "🇳🇱"}, {"kind", "HY2"},
                    {"server", "203.0.113.21:443"}, {"transportRaw", "quic"}, {"transport", "UDP/QUIC"},
                    {"security", "TLS 1.3"}, {"warnUnencrypted", false}, {"engine", "sing-box"}},
        QVariantMap{{"id", "hel-xhttp"}, {"name", "Helsinki XHTTP PQ"}, {"flag", "🇫🇮"}, {"kind", "VLESS"},
                    {"server", "203.0.113.33:443"}, {"transportRaw", "xhttp"}, {"transport", "TCP+XHTTP"},
                    {"security", "Reality"}, {"warnUnencrypted", false}, {"engine", "xray"}},
        QVariantMap{{"id", "tok-tuic"}, {"name", "Tokyo TUIC v5"}, {"flag", "🇯🇵"}, {"kind", "TUIC"},
                    {"server", "203.0.113.48:8443"}, {"transportRaw", "quic"}, {"transport", "UDP/QUIC"},
                    {"security", "TLS 1.3"}, {"warnUnencrypted", false}, {"engine", "sing-box"}},
        QVariantMap{{"id", "nyc-trojan"}, {"name", "New York Trojan gRPC"}, {"flag", "🇺🇸"}, {"kind", "TROJAN"},
                    {"server", "203.0.113.52:443"}, {"transportRaw", "grpc"}, {"transport", "TCP+gRPC"},
                    {"security", "TLS 1.3"}, {"warnUnencrypted", false}, {"engine", "auto"}},
    };
    m_rttById = {{"fra-reality", 35}, {"ams-hy2", 42}, {"hel-xhttp", 51}, {"tok-tuic", 168}, {"nyc-trojan", 112}};
    rebuildFilteredProfiles();

    m_rawFlows = {
        QVariantMap{{"id", "f1"}, {"network", "TCP"}, {"host", "api.github.com:443"}, {"destination", "140.82.121.6:443"},
                    {"source", "127.0.0.1:49102"}, {"port", "443"}, {"process", "git"}, {"upload", 24500.0},
                    {"download", 1842000.0}, {"trafficText", "↓1.8 MB ↑23.9 KB"}},
        QVariantMap{{"id", "f2"}, {"network", "UDP"}, {"host", "cloudflare-dns.com:443"}, {"destination", "1.1.1.1:443"},
                    {"source", "127.0.0.1:53011"}, {"port", "443"}, {"process", "sing-box"}, {"upload", 4200.0},
                    {"download", 12800.0}, {"trafficText", "↓12.5 KB ↑4.1 KB"}},
        QVariantMap{{"id", "f3"}, {"network", "TCP"}, {"host", "crates.io:443"}, {"destination", "18.67.110.9:443"},
                    {"source", "127.0.0.1:49218"}, {"port", "443"}, {"process", "cargo"}, {"upload", 18200.0},
                    {"download", 14200000.0}, {"trafficText", "↓13.5 MB ↑17.8 KB"}},
    };
    m_tcpFlowCount = 2;
    m_udpFlowCount = 1;
    m_tcpFlowRatio = 2.0 / 3.0;
    rebuildFilteredFlows();

    m_customRules = {
        QVariantMap{{"id", "bypass_local"}, {"action", "DIRECT"}, {"enabled", true},
                    {"description", "Local domains"}, {"matchers", "local, lan, home.arpa"}},
        QVariantMap{{"id", "direct_steam"}, {"action", "DIRECT"}, {"enabled", true},
                    {"description", "Direct gaming client"}, {"matchers", "app:steam"}},
        QVariantMap{{"id", "block_trackers"}, {"action", "BLOCK"}, {"enabled", true},
                    {"description", "Telemetry blockers"}, {"matchers", "doubleclick.net, adservice.google.com"}},
    };
    m_subscriptions = {
        QVariantMap{{"id", "eu-prime"}, {"name", "EU Low-Latency Mesh"}, {"url", "https://sub.example.net/eu"},
                    {"count", 14}, {"updatedText", "12m ago"}, {"hasQuota", true}, {"quotaRatio", 0.34},
                    {"quotaText", "34.2 GB / 100.0 GB (34%)"}, {"error", ""}},
        QVariantMap{{"id", "asia-edge"}, {"name", "Asia QUIC Relays"}, {"url", "https://sub.example.net/asia"},
                    {"count", 8}, {"updatedText", "2h ago"}, {"hasQuota", true}, {"quotaRatio", 0.72},
                    {"quotaText", "36.0 GB / 50.0 GB (72%)"}, {"error", ""}},
    };
    m_logs = {
        QStringLiteral("INFO  vortexd ready (sing-box 1.14.7 + xray v26.9.30)"),
        QStringLiteral("NET   TUN interface vx0 up (MTU 1400, strict_route=true)"),
        QStringLiteral("NET   Xray bridge listening on 127.0.0.1:42119 (VLESS Reality)"),
        QStringLiteral("OK    Connected to Frankfurt Reality Vision (35 ms)"),
        QStringLiteral("OK    nftables table inet vortex armed (kill-switch active)"),
    };
    m_coreDoctor = QVariantMap{
        {"healthy", true},
        {"singboxVersion", QStringLiteral("1.14.7")},
        {"singboxPath", QStringLiteral("/usr/bin/sing-box")},
        {"xrayVersion", QStringLiteral("v26.9.30")},
        {"xrayPath", QStringLiteral("~/.local/share/vortex/xray/current/xray")},
        {"issues", QStringList{}},
    };
    m_analytics = QVariantMap{
        {"totalRxText", QStringLiteral("12.4 GB")},
        {"totalTxText", QStringLiteral("1.9 GB")},
        {"topNodes", QVariantList{
                         QVariantMap{{"name", "Frankfurt Reality Vision"}, {"rxText", "7.8 GB"}, {"txText", "1.1 GB"}, {"ratio", 1.0}},
                         QVariantMap{{"name", "Amsterdam Hysteria2"}, {"rxText", "3.1 GB"}, {"txText", "512 MB"}, {"ratio", 0.42}},
                         QVariantMap{{"name", "Helsinki XHTTP PQ"}, {"rxText", "1.5 GB"}, {"txText", "280 MB"}, {"ratio", 0.21}},
                     }},
    };
    runLeakTest();
    runSpeedTest();
}
