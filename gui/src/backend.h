#pragma once

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QLocalSocket>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>
#include <functional>

// Event-driven IPC client speaking vortexd's 4-byte BE length-prefixed JSON protocol.
// Keeps zero blocking calls on the GUI thread and exposes reactive Q_PROPERTY state to QML.
class Backend : public QObject {
    Q_OBJECT

    // Daemon & connection status
    Q_PROPERTY(bool daemonOnline READ daemonOnline NOTIFY statusChanged)
    Q_PROPERTY(bool connected READ connected NOTIFY statusChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QString busyCode READ busyCode NOTIFY busyChanged)
    Q_PROPERTY(QString activeId READ activeId NOTIFY statusChanged)
    Q_PROPERTY(QString activeName READ activeName NOTIFY statusChanged)
    Q_PROPERTY(QString activeFlag READ activeFlag NOTIFY statusChanged)
    Q_PROPERTY(QString activeKind READ activeKind NOTIFY statusChanged)
    Q_PROPERTY(QString activeServer READ activeServer NOTIFY statusChanged)
    Q_PROPERTY(QString activeTransport READ activeTransport NOTIFY statusChanged)
    Q_PROPERTY(QString activeSecurity READ activeSecurity NOTIFY statusChanged)
    Q_PROPERTY(QString activeBackend READ activeBackend NOTIFY statusChanged)
    Q_PROPERTY(QString iface READ iface NOTIFY statusChanged)
    Q_PROPERTY(QString exitIp READ exitIp NOTIFY statusChanged)
    Q_PROPERTY(QString uptimeText READ uptimeText NOTIFY uptimeChanged)
    Q_PROPERTY(bool shieldArmed READ shieldArmed NOTIFY statusChanged)
    Q_PROPERTY(QString operationalMode READ operationalMode NOTIFY statusChanged)
    Q_PROPERTY(QString selectionMode READ selectionMode NOTIFY statusChanged)
    Q_PROPERTY(QString singboxVersion READ singboxVersion NOTIFY statusChanged)
    Q_PROPERTY(QString xrayVersion READ xrayVersion NOTIFY statusChanged)
    Q_PROPERTY(QString socketPath READ socketPath CONSTANT)

    // Live traffic & latency telemetry
    Q_PROPERTY(QString rxRateText READ rxRateText NOTIFY telemetryChanged)
    Q_PROPERTY(QString txRateText READ txRateText NOTIFY telemetryChanged)
    Q_PROPERTY(QString rxPeakText READ rxPeakText NOTIFY telemetryChanged)
    Q_PROPERTY(QString txPeakText READ txPeakText NOTIFY telemetryChanged)
    Q_PROPERTY(QString totalRxText READ totalRxText NOTIFY telemetryChanged)
    Q_PROPERTY(QString totalTxText READ totalTxText NOTIFY telemetryChanged)
    Q_PROPERTY(QVariantList rxHistory READ rxHistory NOTIFY telemetryChanged)
    Q_PROPERTY(QVariantList txHistory READ txHistory NOTIFY telemetryChanged)
    Q_PROPERTY(QVariantList rttHistory READ rttHistory NOTIFY telemetryChanged)
    Q_PROPERTY(int currentRttMs READ currentRttMs NOTIFY telemetryChanged)
    Q_PROPERTY(int minRttMs READ minRttMs NOTIFY telemetryChanged)
    Q_PROPERTY(int maxRttMs READ maxRttMs NOTIFY telemetryChanged)
    Q_PROPERTY(int jitterMs READ jitterMs NOTIFY telemetryChanged)

    // Profiles (filtered & sorted)
    Q_PROPERTY(QVariantList profiles READ profiles NOTIFY profilesChanged)
    Q_PROPERTY(int totalProfileCount READ totalProfileCount NOTIFY profilesChanged)
    Q_PROPERTY(QString searchQuery READ searchQuery WRITE setSearchQuery NOTIFY filterChanged)
    Q_PROPERTY(QString transportFilter READ transportFilter NOTIFY filterChanged)
    Q_PROPERTY(QString sortMode READ sortMode NOTIFY filterChanged)

    // Flows, Routing, Subscriptions, Diagnostics, Logs
    Q_PROPERTY(QVariantList flows READ flows NOTIFY flowsChanged)
    Q_PROPERTY(int tcpFlowCount READ tcpFlowCount NOTIFY flowsChanged)
    Q_PROPERTY(int udpFlowCount READ udpFlowCount NOTIFY flowsChanged)
    Q_PROPERTY(double tcpFlowRatio READ tcpFlowRatio NOTIFY flowsChanged)
    Q_PROPERTY(QString flowsFilter READ flowsFilter NOTIFY flowsChanged)

    Q_PROPERTY(QVariantMap routingPresets READ routingPresets NOTIFY rulesChanged)
    Q_PROPERTY(QVariantList customRules READ customRules NOTIFY rulesChanged)
    Q_PROPERTY(QString routeExplainText READ routeExplainText NOTIFY rulesChanged)

    Q_PROPERTY(QVariantList subscriptions READ subscriptions NOTIFY subsChanged)
    Q_PROPERTY(QStringList logs READ logs NOTIFY logsChanged)
    Q_PROPERTY(bool logsPaused READ logsPaused NOTIFY logsChanged)

    Q_PROPERTY(QVariantMap leakReport READ leakReport NOTIFY diagnosticsChanged)
    Q_PROPERTY(QVariantMap speedReport READ speedReport NOTIFY diagnosticsChanged)
    Q_PROPERTY(QVariantMap reconReport READ reconReport NOTIFY diagnosticsChanged)
    Q_PROPERTY(QVariantMap coreDoctor READ coreDoctor NOTIFY diagnosticsChanged)
    Q_PROPERTY(QVariantMap analytics READ analytics NOTIFY diagnosticsChanged)

    // Toast feedback
    Q_PROPERTY(QString toastMessage READ toastMessage NOTIFY toastChanged)
    Q_PROPERTY(bool toastOk READ toastOk NOTIFY toastChanged)
    Q_PROPERTY(bool toastVisible READ toastVisible NOTIFY toastChanged)

public:
    explicit Backend(const QString &socketPath = {}, bool demoMode = false, QObject *parent = nullptr);
    ~Backend() override;

    static QString resolveSocketPath(const QString &overridePath = {});
    static QString detectCountryFlag(const QString &name);
    static QString formatBytes(double bytes);
    static QString formatRate(double bytesPerSec);
    static QString formatDuration(qint64 secs);
    static QByteArray encodeFrame(const QJsonObject &obj);

    bool daemonOnline() const { return m_daemonOnline; }
    bool connected() const { return m_connected; }
    bool busy() const { return m_busy; }
    QString busyCode() const { return m_busyCode; }
    QString activeId() const { return m_activeId; }
    QString activeName() const { return m_activeName; }
    QString activeFlag() const { return m_activeFlag; }
    QString activeKind() const { return m_activeKind; }
    QString activeServer() const { return m_activeServer; }
    QString activeTransport() const { return m_activeTransport; }
    QString activeSecurity() const { return m_activeSecurity; }
    QString activeBackend() const { return m_activeBackend; }
    QString iface() const { return m_iface; }
    QString exitIp() const { return m_exitIp; }
    QString uptimeText() const { return formatDuration(m_uptimeSecs); }
    bool shieldArmed() const { return m_shieldArmed; }
    QString operationalMode() const { return m_operationalMode; }
    QString selectionMode() const { return m_selectionMode; }
    QString singboxVersion() const { return m_singboxVersion; }
    QString xrayVersion() const { return m_xrayVersion; }
    QString socketPath() const { return m_socketPath; }

    QString rxRateText() const { return formatRate(m_rxBytesSec); }
    QString txRateText() const { return formatRate(m_txBytesSec); }
    QString rxPeakText() const { return formatRate(m_rxPeak); }
    QString txPeakText() const { return formatRate(m_txPeak); }
    QString totalRxText() const { return formatBytes(m_totalRx); }
    QString totalTxText() const { return formatBytes(m_totalTx); }
    QVariantList rxHistory() const { return m_rxHistory; }
    QVariantList txHistory() const { return m_txHistory; }
    QVariantList rttHistory() const { return m_rttHistory; }
    int currentRttMs() const { return m_currentRttMs; }
    int minRttMs() const { return m_minRttMs; }
    int maxRttMs() const { return m_maxRttMs; }
    int jitterMs() const { return m_jitterMs; }

    QVariantList profiles() const { return m_filteredProfiles; }
    int totalProfileCount() const { return m_rawProfiles.size(); }
    QString searchQuery() const { return m_searchQuery; }
    QString transportFilter() const { return m_transportFilter; }
    QString sortMode() const { return m_sortMode; }

    QVariantList flows() const { return m_filteredFlows; }
    int tcpFlowCount() const { return m_tcpFlowCount; }
    int udpFlowCount() const { return m_udpFlowCount; }
    double tcpFlowRatio() const { return m_tcpFlowRatio; }
    QString flowsFilter() const { return m_flowsFilter; }

    QVariantMap routingPresets() const { return m_routingPresets; }
    QVariantList customRules() const { return m_customRules; }
    QString routeExplainText() const { return m_routeExplainText; }

    QVariantList subscriptions() const { return m_subscriptions; }
    QStringList logs() const { return m_logs; }
    bool logsPaused() const { return m_logsPaused; }

    QVariantMap leakReport() const { return m_leakReport; }
    QVariantMap speedReport() const { return m_speedReport; }
    QVariantMap reconReport() const { return m_reconReport; }
    QVariantMap coreDoctor() const { return m_coreDoctor; }
    QVariantMap analytics() const { return m_analytics; }

    QString toastMessage() const { return m_toastMessage; }
    bool toastOk() const { return m_toastOk; }
    bool toastVisible() const { return m_toastVisible; }

    Q_INVOKABLE void refreshAll();
    Q_INVOKABLE void startDaemon();
    Q_INVOKABLE void toggleConnection(const QString &preferredProfileId = {});
    Q_INVOKABLE void connectProfile(const QString &profileId);
    Q_INVOKABLE void disconnectTunnel();
    Q_INVOKABLE void reconnectTunnel();
    Q_INVOKABLE void toggleShield();
    Q_INVOKABLE void setMode(const QString &mode);
    Q_INVOKABLE void setSelectionMode(const QString &mode);

    Q_INVOKABLE void setSearchQuery(const QString &query);
    Q_INVOKABLE void cycleTransportFilter();
    Q_INVOKABLE void cycleSortMode();
    Q_INVOKABLE void cycleFlowsFilter();

    Q_INVOKABLE void importPayload(const QString &raw);
    Q_INVOKABLE void pasteClipboardImport();
    Q_INVOKABLE void removeProfile(const QString &id);
    Q_INVOKABLE void renameProfile(const QString &id, const QString &newName);
    Q_INVOKABLE void probeProfile(const QString &id);
    Q_INVOKABLE void probeAll();
    Q_INVOKABLE void runRecon(const QString &id);

    Q_INVOKABLE void refreshFlows();
    Q_INVOKABLE void killFlow(const QString &id);

    Q_INVOKABLE void togglePreset(const QString &key);
    Q_INVOKABLE void toggleRule(int index);
    Q_INVOKABLE void addRule(const QString &spec);
    Q_INVOKABLE void removeRule(int index);
    Q_INVOKABLE void explainRoute(const QString &target);

    Q_INVOKABLE void syncSubscription(const QString &id);
    Q_INVOKABLE void syncAllSubscriptions();
    Q_INVOKABLE void removeSubscription(const QString &id);

    Q_INVOKABLE void runLeakTest();
    Q_INVOKABLE void refreshBaselineIp();
    Q_INVOKABLE void runSpeedTest();
    Q_INVOKABLE void runCoreDoctor();
    Q_INVOKABLE void updateXrayCore();

    Q_INVOKABLE void toggleLogsPaused();
    Q_INVOKABLE void clearLogs();
    Q_INVOKABLE void copyText(const QString &text);
    Q_INVOKABLE void dismissToast();

signals:
    void statusChanged();
    void uptimeChanged();
    void busyChanged();
    void telemetryChanged();
    void profilesChanged();
    void filterChanged();
    void flowsChanged();
    void rulesChanged();
    void subsChanged();
    void logsChanged();
    void diagnosticsChanged();
    void toastChanged();

private:
    using ReplyCallback = std::function<void(const QJsonObject &, const QString &error)>;

    void connectEventStream();
    void onEventSocketReadyRead();
    void handleDaemonEvent(const QJsonObject &ev);
    void sendRequest(const QJsonObject &req, ReplyCallback cb, int timeoutMs = 30000);
    void applyStatusJson(const QJsonObject &st);
    void applyProfilesJson(const QJsonArray &arr);
    void applyFlowsJson(const QJsonArray &arr);
    void applyRulesJson(const QJsonObject &cfg);
    void applySubsJson(const QJsonArray &arr);
    void applyHistoryJson(const QJsonObject &hist);
    void rebuildFilteredProfiles();
    void rebuildFilteredFlows();
    void persistRulesConfig();
    void recordRttSample(int ms);
    void setBusy(bool active, const QString &code = {});
    void showToast(const QString &message, bool ok);
    void loadDemoDataset();

    QString m_socketPath;
    bool m_demoMode = false;
    QLocalSocket m_eventSocket;
    QByteArray m_eventBuffer;
    QTimer m_reconnectTimer;
    int m_reconnectMs = 1000;
    QTimer m_uptimeTimer;
    QTimer m_toastTimer;

    bool m_daemonOnline = false;
    bool m_connected = false;
    bool m_busy = false;
    QString m_busyCode;
    QString m_activeId;
    QString m_activeName;
    QString m_activeFlag;
    QString m_activeKind;
    QString m_activeServer;
    QString m_activeTransport;
    QString m_activeSecurity;
    QString m_activeBackend;
    QString m_iface;
    QString m_exitIp;
    qint64 m_uptimeSecs = 0;
    bool m_shieldArmed = false;
    QString m_operationalMode{"tunnel"};
    QString m_selectionMode{"Manual"};
    QString m_singboxVersion;
    QString m_xrayVersion;

    double m_rxBytesSec = 0.0;
    double m_txBytesSec = 0.0;
    double m_rxPeak = 0.0;
    double m_txPeak = 0.0;
    double m_totalRx = 0.0;
    double m_totalTx = 0.0;
    QVariantList m_rxHistory;
    QVariantList m_txHistory;
    QVariantList m_rttHistory;
    int m_currentRttMs = 0;
    int m_minRttMs = 0;
    int m_maxRttMs = 0;
    int m_jitterMs = 0;

    QVariantList m_rawProfiles;
    QVariantList m_filteredProfiles;
    QHash<QString, int> m_rttById; // -1 = timeout, >=0 = ms
    QSet<QString> m_probingIds;
    QString m_searchQuery;
    QString m_transportFilter{"all"};
    QString m_sortMode{"name"};

    QVariantList m_rawFlows;
    QVariantList m_filteredFlows;
    int m_tcpFlowCount = 0;
    int m_udpFlowCount = 0;
    double m_tcpFlowRatio = 0.5;
    QString m_flowsFilter{"all"};

    QJsonObject m_rawRulesConfig;
    QVariantMap m_routingPresets;
    QVariantList m_customRules;
    QString m_routeExplainText;

    QVariantList m_subscriptions;
    QStringList m_logs;
    bool m_logsPaused = false;

    QVariantMap m_leakReport;
    QVariantMap m_speedReport;
    QVariantMap m_reconReport;
    QVariantMap m_coreDoctor;
    QVariantMap m_analytics;

    QString m_toastMessage;
    bool m_toastOk = true;
    bool m_toastVisible = false;
};
