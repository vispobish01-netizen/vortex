import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 1120
    height: 740
    minimumWidth: 840
    minimumHeight: 560
    visible: true
    title: "Vortex"
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft

    // Semantic theme palette derived live from Omarchy colors.toml
    readonly property color surfaceColor: theme.colors.lighter_background || (theme.light ? "#f0f2f5" : "#151921")
    readonly property color railColor: theme.colors.dark_background || (theme.light ? "#e8ebef" : "#0b0d12")
    readonly property color borderColor: theme.colors.selection || (theme.light ? "#d2d8e0" : "#242933")
    readonly property color mutedColor: theme.colors.dark_foreground || theme.colors.muted || theme.foreground
    readonly property color brightColor: theme.colors.bright_foreground || theme.foreground
    readonly property color greenColor: theme.colors.bright_green || theme.colors.green || "#56d364"
    readonly property color cyanColor: theme.colors.bright_cyan || theme.colors.cyan || "#56d4dd"
    readonly property color blueColor: theme.colors.bright_blue || theme.colors.blue || "#58a6ff"
    readonly property color purpleColor: theme.colors.bright_magenta || theme.colors.magenta || "#a28ab5"
    readonly property color yellowColor: theme.colors.bright_yellow || theme.colors.yellow || "#c7a85d"
    readonly property color redColor: theme.colors.bright_red || theme.colors.red || "#c46363"
    readonly property int cardRadius: theme.radius
    readonly property int chipRadius: Math.min(4, theme.radius)

    // 0: Dashboard, 1: Nodes, 2: Flows, 3: Routing, 4: Subscriptions, 5: Diagnostics
    property int page: 0
    // Sub-tab inside Diagnostics: 0 Security & Speed, 1 Analytics & Cores, 2 Logs
    property int diagTab: 0
    property string renameTargetId: ""
    property string renameTargetName: ""

    readonly property bool typing: importDialog.opened || renameDialog.opened || addRuleDialog.opened
                                   || searchField.activeFocus || explainField.activeFocus

    function rttColor(ms) {
        if (ms < 0)
            return ms === -1 ? win.redColor : win.mutedColor
        if (ms < 80)
            return win.greenColor
        if (ms < 160)
            return win.cyanColor
        if (ms < 280)
            return win.yellowColor
        return win.redColor
    }

    function rttLabel(ms, probing) {
        if (probing)
            return "…"
        if (ms === -2)
            return "—"
        if (ms === -1)
            return qsTr("timeout")
        return ms + " ms"
    }

    function kindColor(kind) {
        if (kind === "VLESS" || kind === "XRAY")
            return win.cyanColor
        if (kind === "HY2" || kind === "TUIC")
            return win.purpleColor
        if (kind === "TROJAN")
            return win.blueColor
        if (kind === "VMESS")
            return win.greenColor
        return win.yellowColor
    }

    function nextFailoverMode() {
        if (backend.selectionMode === "Manual")
            return "AutoBest"
        if (backend.selectionMode === "AutoBest")
            return "FallbackGroup"
        if (backend.selectionMode === "FallbackGroup")
            return "LoadBalanceGroup"
        return "Manual"
    }

    // Window-scoped keyboard shortcuts (disabled while typing into any text field)
    Shortcut { sequence: "1"; enabled: !win.typing; onActivated: win.page = 0 }
    Shortcut { sequence: "2"; enabled: !win.typing; onActivated: win.page = 1 }
    Shortcut { sequence: "3"; enabled: !win.typing; onActivated: { win.page = 2; backend.refreshFlows() } }
    Shortcut { sequence: "4"; enabled: !win.typing; onActivated: win.page = 3 }
    Shortcut { sequence: "5"; enabled: !win.typing; onActivated: win.page = 4 }
    Shortcut { sequence: "6"; enabled: !win.typing; onActivated: win.page = 5 }
    Shortcut { sequence: "Space"; enabled: !win.typing; onActivated: backend.toggleConnection("") }
    Shortcut { sequence: "M"; enabled: !win.typing; onActivated: backend.setMode(backend.operationalMode === "tunnel" ? "proxy" : "tunnel") }
    Shortcut { sequence: "K"; enabled: !win.typing; onActivated: backend.toggleShield() }
    Shortcut { sequence: "A"; enabled: !win.typing; onActivated: importDialog.open() }
    Shortcut { sequence: "T"; enabled: !win.typing; onActivated: backend.probeAll() }
    Shortcut { sequence: "F"; enabled: !win.typing; onActivated: backend.setSelectionMode(win.nextFailoverMode()) }
    Shortcut { sequence: "/"; enabled: !win.typing; onActivated: { win.page = 1; searchField.forceActiveFocus() } }
    Shortcut { sequence: "?"; enabled: !win.typing; onActivated: helpPopup.opened ? helpPopup.close() : helpPopup.open() }
    Shortcut { sequence: "Q"; enabled: !win.typing; onActivated: Qt.quit() }
    Shortcut {
        sequence: "Escape"
        enabled: !win.typing
        onActivated: {
            if (helpPopup.opened)
                helpPopup.close()
            else if (reconDialog.opened)
                reconDialog.close()
        }
    }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        RowLayout {
            anchors.fill: parent
            spacing: 0

            // ─────────────────── Left Engineering Navigation Rail ───────────────────
            Rectangle {
                Layout.preferredWidth: 214
                Layout.fillHeight: true
                color: win.railColor

                Rectangle {
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    anchors.right: parent.right
                    width: 1
                    color: win.borderColor
                }

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 14
                    spacing: 10

                    // Brand & daemon status
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 10

                        Image {
                            source: "qrc:/vortex-gui.svg"
                            Layout.preferredWidth: 32
                            Layout.preferredHeight: 32
                            sourceSize.width: 64
                            sourceSize.height: 64
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 1

                            RowLayout {
                                spacing: 6
                                Label {
                                    text: "VORTEX"
                                    font.pixelSize: 15
                                    font.bold: true
                                    color: win.brightColor
                                }
                                Label {
                                    text: "v0.4"
                                    font.pixelSize: 11
                                    color: win.mutedColor
                                }
                            }

                            RowLayout {
                                spacing: 5
                                Rectangle {
                                    Layout.preferredWidth: 7
                                    Layout.preferredHeight: 7
                                    radius: 4
                                    color: backend.daemonOnline ? win.greenColor : win.redColor
                                }
                                Label {
                                    text: backend.daemonOnline ? qsTr("vortexd online") : qsTr("vortexd offline")
                                    font.pixelSize: 11
                                    color: backend.daemonOnline ? win.mutedColor : win.redColor
                                }
                            }
                        }
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 1
                        color: win.borderColor
                    }

                    // Primary navigation items
                    Repeater {
                        model: [
                            { idx: 0, key: "1", label: qsTr("Dashboard"), badge: "" },
                            { idx: 1, key: "2", label: qsTr("Nodes"), badge: String(backend.totalProfileCount) },
                            { idx: 2, key: "3", label: qsTr("Flows"), badge: String(backend.tcpFlowCount + backend.udpFlowCount) },
                            { idx: 3, key: "4", label: qsTr("Routing"), badge: String(backend.customRules.length) },
                            { idx: 4, key: "5", label: qsTr("Subscriptions"), badge: String(backend.subscriptions.length) },
                            { idx: 5, key: "6", label: qsTr("Diagnostics"), badge: "" }
                        ]

                        delegate: Rectangle {
                            id: navItem
                            required property var modelData
                            readonly property bool active: win.page === modelData.idx
                            objectName: "nav_" + modelData.idx
                            Layout.fillWidth: true
                            Layout.preferredHeight: 36
                            radius: win.chipRadius
                            color: navItem.active ? theme.colors.selection : (navMouse.containsMouse ? win.surfaceColor : "transparent")

                            Rectangle {
                                visible: navItem.active
                                anchors.left: parent.left
                                anchors.top: parent.top
                                anchors.bottom: parent.bottom
                                anchors.topMargin: 6
                                anchors.bottomMargin: 6
                                width: 3
                                radius: 2
                                color: theme.accent
                            }

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 12
                                anchors.rightMargin: 10
                                spacing: 8

                                Label {
                                    Layout.fillWidth: true
                                    text: navItem.modelData.label
                                    font.pixelSize: 13
                                    font.bold: navItem.active
                                    color: navItem.active ? win.brightColor : theme.foreground
                                    elide: Text.ElideRight
                                }

                                Rectangle {
                                    visible: navItem.modelData.badge !== ""
                                    Layout.preferredHeight: 18
                                    Layout.preferredWidth: Math.max(22, badgeLbl.implicitWidth + 10)
                                    radius: win.chipRadius
                                    color: navItem.active ? theme.accent : win.surfaceColor

                                    Label {
                                        id: badgeLbl
                                        anchors.centerIn: parent
                                        text: navItem.modelData.badge
                                        font.pixelSize: 10
                                        font.bold: true
                                        color: navItem.active ? theme.accentForeground : win.mutedColor
                                    }
                                }
                            }

                            MouseArea {
                                id: navMouse
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: {
                                    win.page = navItem.modelData.idx
                                    if (navItem.modelData.idx === 2)
                                        backend.refreshFlows()
                                }
                            }
                        }
                    }

                    Item { Layout.fillHeight: true }

                    // Compact quick controls card
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: quickCol.implicitHeight + 20
                        radius: win.cardRadius
                        color: win.surfaceColor
                        border.color: win.borderColor
                        border.width: 1

                        ColumnLayout {
                            id: quickCol
                            anchors.fill: parent
                            anchors.margins: 10
                            spacing: 8

                            Label {
                                text: qsTr("Mode")
                                font.pixelSize: 11
                                font.bold: true
                                color: win.mutedColor
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 4

                                Rectangle {
                                    objectName: "modeTunnelBtn"
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: 28
                                    radius: win.chipRadius
                                    color: backend.operationalMode === "tunnel" ? win.cyanColor : win.railColor
                                    Label {
                                        anchors.centerIn: parent
                                        text: "TUN"
                                        font.pixelSize: 11
                                        font.bold: true
                                        color: backend.operationalMode === "tunnel" ? theme.accentForeground : win.mutedColor
                                    }
                                    MouseArea {
                                        anchors.fill: parent
                                        cursorShape: Qt.PointingHandCursor
                                        onClicked: backend.setMode("tunnel")
                                    }
                                }

                                Rectangle {
                                    objectName: "modeProxyBtn"
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: 28
                                    radius: win.chipRadius
                                    color: backend.operationalMode === "proxy" ? win.yellowColor : win.railColor
                                    Label {
                                        anchors.centerIn: parent
                                        text: "PROXY"
                                        font.pixelSize: 11
                                        font.bold: true
                                        color: backend.operationalMode === "proxy" ? theme.accentForeground : win.mutedColor
                                    }
                                    MouseArea {
                                        anchors.fill: parent
                                        cursorShape: Qt.PointingHandCursor
                                        onClicked: backend.setMode("proxy")
                                    }
                                }
                            }

                            Rectangle {
                                objectName: "shieldToggleBtn"
                                Layout.fillWidth: true
                                Layout.preferredHeight: 30
                                radius: win.chipRadius
                                color: backend.shieldArmed ? win.greenColor : win.railColor
                                border.color: backend.shieldArmed ? win.greenColor : win.borderColor

                                RowLayout {
                                    anchors.centerIn: parent
                                    spacing: 6
                                    Label {
                                        text: backend.shieldArmed ? qsTr("Shield Armed") : qsTr("Shield Off")
                                        font.pixelSize: 11
                                        font.bold: true
                                        color: backend.shieldArmed ? theme.accentForeground : win.mutedColor
                                    }
                                }
                                MouseArea {
                                    anchors.fill: parent
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: backend.toggleShield()
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 1
                                color: win.borderColor
                            }

                            Label {
                                Layout.fillWidth: true
                                text: "sing-box " + (backend.singboxVersion || "—")
                                font.pixelSize: 10
                                color: win.mutedColor
                                elide: Text.ElideRight
                            }
                            Label {
                                Layout.fillWidth: true
                                text: "Xray " + (backend.xrayVersion || "—")
                                font.pixelSize: 10
                                color: win.mutedColor
                                elide: Text.ElideRight
                            }
                        }
                    }

                    Button {
                        Layout.fillWidth: true
                        text: qsTr("Shortcuts (?)")
                        flat: true
                        Material.roundedScale: theme.radius
                        focusPolicy: Qt.NoFocus
                        onClicked: helpPopup.open()
                    }
                }
            }

            // ─────────────────── Main Content Column ───────────────────
            ColumnLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 0

                // Top Hero Connection Header Strip
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 74
                    color: win.surfaceColor

                    Rectangle {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.bottom: parent.bottom
                        height: 1
                        color: win.borderColor
                    }

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 20
                        anchors.rightMargin: 20
                        spacing: 14

                        // Primary Connect / Disconnect Hero Button
                        Button {
                            id: connectHeroBtn
                            objectName: "connectHeroBtn"
                            Layout.preferredWidth: 146
                            Layout.preferredHeight: 40
                            highlighted: true
                            Material.roundedScale: theme.radius
                            Material.accent: backend.connected ? win.redColor : theme.accent
                            focusPolicy: Qt.NoFocus
                            enabled: !backend.busy && backend.daemonOnline
                            text: backend.busy
                                      ? qsTr("Working…")
                                      : (backend.connected ? qsTr("Disconnect") : qsTr("Connect"))
                            onClicked: backend.toggleConnection("")
                            contentItem: Label {
                                text: connectHeroBtn.text
                                font.pixelSize: 13
                                font.bold: true
                                color: theme.accentForeground
                                horizontalAlignment: Text.AlignHCenter
                                verticalAlignment: Text.AlignVCenter
                            }
                        }

                        // Active tunnel telemetry summary OR daemon-offline action
                        ColumnLayout {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 120
                            spacing: 3
                            visible: backend.daemonOnline

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 8
                                Rectangle {
                                    Layout.preferredWidth: 9
                                    Layout.preferredHeight: 9
                                    radius: 5
                                    color: backend.connected ? win.greenColor : win.mutedColor
                                }
                                Label {
                                    objectName: "heroStatusLabel"
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 60
                                    text: backend.connected
                                              ? (backend.activeFlag + " " + backend.activeName)
                                              : qsTr("Standby — Direct Connection")
                                    font.pixelSize: 15
                                    font.bold: true
                                    color: win.brightColor
                                    elide: Text.ElideRight
                                }
                                Rectangle {
                                    visible: backend.connected && backend.activeKind !== "" && win.width >= 960
                                    Layout.preferredHeight: 20
                                    Layout.preferredWidth: kindBadgeLbl.implicitWidth + 12
                                    radius: win.chipRadius
                                    color: win.railColor
                                    border.color: win.kindColor(backend.activeKind)
                                    Label {
                                        id: kindBadgeLbl
                                        anchors.centerIn: parent
                                        text: backend.activeKind + " · " + backend.activeTransport
                                        font.pixelSize: 10
                                        font.bold: true
                                        color: win.kindColor(backend.activeKind)
                                    }
                                }
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10
                                Label {
                                    text: backend.connected
                                              ? qsTr("Exit: %1").arg(backend.exitIp || "…")
                                              : qsTr("Proxy listener ready at 127.0.0.1:1080")
                                    font.pixelSize: 11
                                    color: backend.connected ? win.greenColor : win.mutedColor
                                    elide: Text.ElideRight
                                    Layout.maximumWidth: 220
                                }
                                Label {
                                    visible: backend.connected && win.width >= 920
                                    text: qsTr("Uptime: %1").arg(backend.uptimeText)
                                    font.pixelSize: 11
                                    color: win.mutedColor
                                }
                                Label {
                                    visible: backend.connected && backend.currentRttMs > 0
                                    text: backend.currentRttMs + " ms"
                                    font.pixelSize: 11
                                    font.bold: true
                                    color: win.rttColor(backend.currentRttMs)
                                }
                                Label {
                                    visible: backend.connected && backend.activeBackend !== "" && win.width >= 1000
                                    text: backend.activeBackend
                                    font.pixelSize: 11
                                    color: win.cyanColor
                                }
                                Item { Layout.fillWidth: true }
                            }
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            visible: !backend.daemonOnline
                            spacing: 12

                            Label {
                                Layout.fillWidth: true
                                text: qsTr("vortexd background service is not running.")
                                font.pixelSize: 13
                                font.bold: true
                                color: win.yellowColor
                                wrapMode: Text.Wrap
                            }
                            Button {
                                id: startDaemonBtn
                                text: qsTr("Start vortexd")
                                highlighted: true
                                Material.roundedScale: theme.radius
                                focusPolicy: Qt.NoFocus
                                onClicked: backend.startDaemon()
                                contentItem: Label {
                                    text: startDaemonBtn.text
                                    font: startDaemonBtn.font
                                    color: theme.accentForeground
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }

                        // Right header action chips
                        RowLayout {
                            spacing: 2

                            Button {
                                leftPadding: 8
                                rightPadding: 8
                                font.pixelSize: 12
                                text: qsTr("Failover: %1").arg(backend.selectionMode)
                                flat: true
                                Material.roundedScale: theme.radius
                                focusPolicy: Qt.NoFocus
                                onClicked: backend.setSelectionMode(win.nextFailoverMode())
                            }
                            Button {
                                leftPadding: 8
                                rightPadding: 8
                                font.pixelSize: 12
                                text: qsTr("Ping All")
                                flat: true
                                Material.roundedScale: theme.radius
                                focusPolicy: Qt.NoFocus
                                onClicked: backend.probeAll()
                            }
                            Button {
                                leftPadding: 8
                                rightPadding: 8
                                font.pixelSize: 12
                                text: qsTr("+ Import")
                                flat: true
                                Material.roundedScale: theme.radius
                                focusPolicy: Qt.NoFocus
                                onClicked: importDialog.open()
                            }
                        }
                    }
                }

                // ─────────────────── Page Stack ───────────────────
                StackLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    currentIndex: win.page

                    // ═══════════════ PAGE 0: DASHBOARD ═══════════════
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 18
                            spacing: 14

                            // Top 4 Engineering Telemetry KPI Cards
                            RowLayout {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 88
                                spacing: 12

                                // Card 1: Download
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: win.cardRadius
                                    color: win.surfaceColor
                                    border.color: win.borderColor
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 12
                                        spacing: 3
                                        Label { text: qsTr("Download"); font.pixelSize: 11; color: win.mutedColor }
                                        Label {
                                            text: "↓ " + backend.rxRateText
                                            font.pixelSize: 20
                                            font.bold: true
                                            color: win.cyanColor
                                        }
                                        Label {
                                            text: qsTr("Peak %1 · Total %2").arg(backend.rxPeakText, backend.totalRxText)
                                            font.pixelSize: 10
                                            color: win.mutedColor
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                        }
                                    }
                                }

                                // Card 2: Upload
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: win.cardRadius
                                    color: win.surfaceColor
                                    border.color: win.borderColor
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 12
                                        spacing: 3
                                        Label { text: qsTr("Upload"); font.pixelSize: 11; color: win.mutedColor }
                                        Label {
                                            text: "↑ " + backend.txRateText
                                            font.pixelSize: 20
                                            font.bold: true
                                            color: win.purpleColor
                                        }
                                        Label {
                                            text: qsTr("Peak %1 · Total %2").arg(backend.txPeakText, backend.totalTxText)
                                            font.pixelSize: 10
                                            color: win.mutedColor
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                        }
                                    }
                                }

                                // Card 3: Latency & Jitter
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: win.cardRadius
                                    color: win.surfaceColor
                                    border.color: win.borderColor
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 12
                                        spacing: 3
                                        Label { text: qsTr("Latency & Jitter"); font.pixelSize: 11; color: win.mutedColor }
                                        Label {
                                            text: backend.currentRttMs > 0 ? (backend.currentRttMs + " ms") : "—"
                                            font.pixelSize: 20
                                            font.bold: true
                                            color: backend.currentRttMs > 0 ? win.rttColor(backend.currentRttMs) : win.mutedColor
                                        }
                                        Label {
                                            text: backend.currentRttMs > 0
                                                      ? qsTr("Min %1 · Max %2 · ±%3ms").arg(backend.minRttMs).arg(backend.maxRttMs).arg(backend.jitterMs)
                                                      : qsTr("Waiting for echo")
                                            font.pixelSize: 10
                                            color: win.mutedColor
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                        }
                                    }
                                }

                                // Card 4: Flows & Security
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: win.cardRadius
                                    color: win.surfaceColor
                                    border.color: win.borderColor
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 12
                                        spacing: 3
                                        Label { text: qsTr("Perimeter & Flows"); font.pixelSize: 11; color: win.mutedColor }
                                        Label {
                                            text: backend.shieldArmed ? qsTr("Protected") : qsTr("Standard")
                                            font.pixelSize: 20
                                            font.bold: true
                                            color: backend.shieldArmed ? win.greenColor : win.yellowColor
                                        }
                                        Label {
                                            text: qsTr("TCP %1 · UDP %2 · %3")
                                                      .arg(backend.tcpFlowCount)
                                                      .arg(backend.udpFlowCount)
                                                      .arg(backend.operationalMode === "tunnel" ? "vx0" : ":1080")
                                            font.pixelSize: 10
                                            color: win.mutedColor
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                        }
                                    }
                                }
                            }

                            // Hero Live Dual-Series Throughput Chart
                            Rectangle {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                Layout.minimumHeight: 190
                                radius: win.cardRadius
                                color: win.surfaceColor
                                border.color: win.borderColor

                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 14
                                    spacing: 8

                                    RowLayout {
                                        Layout.fillWidth: true
                                        Label {
                                            text: qsTr("Live Throughput Spectrum")
                                            font.pixelSize: 13
                                            font.bold: true
                                            color: win.brightColor
                                        }
                                        Item { Layout.fillWidth: true }
                                        Rectangle { Layout.preferredWidth: 10; Layout.preferredHeight: 3; radius: 2; color: win.cyanColor }
                                        Label { text: qsTr("Download"); font.pixelSize: 11; color: win.mutedColor }
                                        Rectangle { Layout.preferredWidth: 10; Layout.preferredHeight: 3; radius: 2; color: win.purpleColor }
                                        Label { text: qsTr("Upload"); font.pixelSize: 11; color: win.mutedColor }
                                    }

                                    TrafficChart {
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        primarySeries: backend.rxHistory
                                        secondarySeries: backend.txHistory
                                        primaryColor: win.cyanColor
                                        secondaryColor: win.purpleColor
                                        gridColor: win.borderColor
                                        textColor: win.mutedColor
                                        unit: "rate"
                                        fillPrimary: true
                                    }
                                }
                            }

                            // Bottom Split: RTT Jitter Chart + Quick Node Switcher
                            RowLayout {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 195
                                spacing: 14

                                // RTT Jitter Chart
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: win.cardRadius
                                    color: win.surfaceColor
                                    border.color: win.borderColor

                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 14
                                        spacing: 6

                                        RowLayout {
                                            Layout.fillWidth: true
                                            Label {
                                                text: qsTr("RTT Jitter History")
                                                font.pixelSize: 13
                                                font.bold: true
                                                color: win.brightColor
                                            }
                                            Item { Layout.fillWidth: true }
                                            Label {
                                                text: backend.iface ? ("iface: " + backend.iface) : ""
                                                font.pixelSize: 11
                                                color: win.mutedColor
                                            }
                                        }

                                        TrafficChart {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            primarySeries: backend.rttHistory
                                            primaryColor: win.yellowColor
                                            gridColor: win.borderColor
                                            textColor: win.mutedColor
                                            unit: "ms"
                                            fillPrimary: true
                                        }
                                    }
                                }

                                // Quick Node Switcher
                                Rectangle {
                                    Layout.preferredWidth: Math.min(360, Math.max(240, win.width * 0.30))
                                    Layout.fillHeight: true
                                    radius: win.cardRadius
                                    color: win.surfaceColor
                                    border.color: win.borderColor

                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 14
                                        spacing: 6

                                        RowLayout {
                                            Layout.fillWidth: true
                                            Label {
                                                text: qsTr("Quick Switch Nodes")
                                                font.pixelSize: 13
                                                font.bold: true
                                                color: win.brightColor
                                            }
                                            Item { Layout.fillWidth: true }
                                            Label {
                                                text: qsTr("View all →")
                                                font.pixelSize: 11
                                                color: theme.accent
                                                MouseArea {
                                                    anchors.fill: parent
                                                    cursorShape: Qt.PointingHandCursor
                                                    onClicked: win.page = 1
                                                }
                                            }
                                        }

                                        ListView {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            clip: true
                                            model: backend.profiles
                                            spacing: 4
                                            delegate: Rectangle {
                                                required property var modelData
                                                width: ListView.view.width
                                                height: 30
                                                radius: win.chipRadius
                                                color: modelData.active
                                                           ? theme.colors.selection
                                                           : (qNodeMouse.containsMouse ? win.railColor : "transparent")

                                                RowLayout {
                                                    anchors.fill: parent
                                                    anchors.leftMargin: 8
                                                    anchors.rightMargin: 8
                                                    spacing: 6

                                                    Rectangle {
                                                        Layout.preferredWidth: 7
                                                        Layout.preferredHeight: 7
                                                        radius: 4
                                                        color: modelData.active ? win.greenColor : win.borderColor
                                                    }
                                                    Label {
                                                        text: modelData.flag + " " + modelData.name
                                                        Layout.fillWidth: true
                                                        font.pixelSize: 12
                                                        font.bold: modelData.active
                                                        color: modelData.active ? win.greenColor : win.brightColor
                                                        elide: Text.ElideRight
                                                    }
                                                    Label {
                                                        text: modelData.kind
                                                        font.pixelSize: 10
                                                        font.bold: true
                                                        color: win.kindColor(modelData.kind)
                                                    }
                                                    Label {
                                                        text: win.rttLabel(modelData.rttMs, modelData.probing)
                                                        font.pixelSize: 11
                                                        font.bold: true
                                                        color: win.rttColor(modelData.rttMs)
                                                    }
                                                }

                                                MouseArea {
                                                    id: qNodeMouse
                                                    anchors.fill: parent
                                                    hoverEnabled: true
                                                    cursorShape: Qt.PointingHandCursor
                                                    onClicked: backend.connectProfile(modelData.id)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ═══════════════ PAGE 1: NODES MATRIX ═══════════════
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 18
                            spacing: 12

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 8

                                TextField {
                                    id: searchField
                                    objectName: "searchField"
                                    Layout.fillWidth: true
                                    placeholderText: qsTr("Filter nodes by name, protocol, server, or transport…")
                                    text: backend.searchQuery
                                    onTextChanged: backend.setSearchQuery(text)
                                }

                                Button {
                                    text: qsTr("Transport: %1").arg(backend.transportFilter.toUpperCase())
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.cycleTransportFilter()
                                }
                                Button {
                                    text: qsTr("Sort: %1").arg(backend.sortMode)
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.cycleSortMode()
                                }
                                Button {
                                    text: qsTr("Paste")
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.pasteClipboardImport()
                                }
                                Button {
                                    id: addNodeBtn
                                    text: qsTr("Add Node")
                                    highlighted: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: importDialog.open()
                                    contentItem: Label {
                                        text: addNodeBtn.text
                                        font: addNodeBtn.font
                                        color: theme.accentForeground
                                        horizontalAlignment: Text.AlignHCenter
                                        verticalAlignment: Text.AlignVCenter
                                    }
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                radius: win.cardRadius
                                color: win.surfaceColor
                                border.color: win.borderColor

                                ListView {
                                    id: nodesList
                                    objectName: "nodesList"
                                    anchors.fill: parent
                                    anchors.margins: 8
                                    clip: true
                                    spacing: 6
                                    model: backend.profiles

                                    delegate: Rectangle {
                                        required property var modelData
                                        width: ListView.view.width
                                        height: 58
                                        radius: win.chipRadius
                                        color: modelData.active ? theme.colors.selection : win.railColor
                                        border.color: modelData.active ? win.greenColor : win.borderColor

                                        RowLayout {
                                            anchors.fill: parent
                                            anchors.leftMargin: 12
                                            anchors.rightMargin: 10
                                            spacing: 8

                                            Rectangle {
                                                Layout.preferredWidth: 9
                                                Layout.preferredHeight: 9
                                                radius: 5
                                                color: modelData.active ? win.greenColor : win.borderColor
                                            }

                                            ColumnLayout {
                                                Layout.fillWidth: true
                                                Layout.minimumWidth: 140
                                                spacing: 2

                                                RowLayout {
                                                    Layout.fillWidth: true
                                                    spacing: 8
                                                    Label {
                                                        Layout.fillWidth: true
                                                        Layout.minimumWidth: 60
                                                        text: modelData.flag + " " + modelData.name
                                                        font.pixelSize: 13
                                                        font.bold: true
                                                        color: modelData.active ? win.greenColor : win.brightColor
                                                        elide: Text.ElideRight
                                                    }
                                                    Rectangle {
                                                        Layout.preferredHeight: 18
                                                        Layout.preferredWidth: protoTag.implicitWidth + 10
                                                        radius: win.chipRadius
                                                        color: win.surfaceColor
                                                        border.color: win.kindColor(modelData.kind)
                                                        Label {
                                                            id: protoTag
                                                            anchors.centerIn: parent
                                                            text: modelData.kind
                                                            font.pixelSize: 10
                                                            font.bold: true
                                                            color: win.kindColor(modelData.kind)
                                                        }
                                                    }
                                                }

                                                Label {
                                                    Layout.fillWidth: true
                                                    text: modelData.server + "  ·  " + modelData.transport + "/" + modelData.security + "  ·  " + modelData.engine
                                                    font.pixelSize: 11
                                                    color: modelData.warnUnencrypted ? win.yellowColor : win.mutedColor
                                                    elide: Text.ElideRight
                                                }
                                            }

                                            Label {
                                                Layout.preferredWidth: 56
                                                horizontalAlignment: Text.AlignRight
                                                text: win.rttLabel(modelData.rttMs, modelData.probing)
                                                font.pixelSize: 12
                                                font.bold: true
                                                color: win.rttColor(modelData.rttMs)
                                            }

                                            RowLayout {
                                                spacing: 2

                                                Button {
                                                    Layout.preferredWidth: 74
                                                    leftPadding: 8
                                                    rightPadding: 8
                                                    topPadding: 4
                                                    bottomPadding: 4
                                                    font.pixelSize: 12
                                                    text: modelData.active ? qsTr("Active") : qsTr("Connect")
                                                    flat: modelData.active
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: backend.connectProfile(modelData.id)
                                                }
                                                Button {
                                                    leftPadding: 8
                                                    rightPadding: 8
                                                    topPadding: 4
                                                    bottomPadding: 4
                                                    font.pixelSize: 12
                                                    text: qsTr("Ping")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: backend.probeProfile(modelData.id)
                                                }
                                                Button {
                                                    leftPadding: 8
                                                    rightPadding: 8
                                                    topPadding: 4
                                                    bottomPadding: 4
                                                    font.pixelSize: 12
                                                    text: qsTr("Recon")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: {
                                                        backend.runRecon(modelData.id)
                                                        reconDialog.open()
                                                    }
                                                }
                                                Button {
                                                    leftPadding: 8
                                                    rightPadding: 8
                                                    topPadding: 4
                                                    bottomPadding: 4
                                                    font.pixelSize: 12
                                                    text: qsTr("Rename")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: {
                                                        win.renameTargetId = modelData.id
                                                        win.renameTargetName = modelData.name
                                                        renameDialog.open()
                                                    }
                                                }
                                                Button {
                                                    leftPadding: 8
                                                    rightPadding: 8
                                                    topPadding: 4
                                                    bottomPadding: 4
                                                    font.pixelSize: 12
                                                    text: qsTr("Delete")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    enabled: !modelData.active
                                                    onClicked: backend.removeProfile(modelData.id)
                                                }
                                            }
                                        }
                                    }
                                }

                                Label {
                                    anchors.centerIn: parent
                                    visible: nodesList.count === 0
                                    text: qsTr("No profiles found. Press A or click Add Node to import links, JSON, YAML, or subscriptions.")
                                    color: win.mutedColor
                                    wrapMode: Text.Wrap
                                    horizontalAlignment: Text.AlignHCenter
                                    width: Math.min(parent.width - 48, 420)
                                }
                            }
                        }
                    }

                    // ═══════════════ PAGE 2: ACTIVE FLOWS ═══════════════
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 18
                            spacing: 12

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 12

                                Label {
                                    text: qsTr("Active Packet Flows")
                                    font.pixelSize: 16
                                    font.bold: true
                                    color: win.brightColor
                                }
                                Label {
                                    text: qsTr("TCP %1 · UDP %2").arg(backend.tcpFlowCount).arg(backend.udpFlowCount)
                                    font.pixelSize: 12
                                    color: win.cyanColor
                                    font.bold: true
                                }

                                // Visual TCP/UDP split bar
                                Rectangle {
                                    Layout.preferredWidth: 140
                                    Layout.preferredHeight: 8
                                    radius: 4
                                    color: win.purpleColor
                                    clip: true
                                    Rectangle {
                                        width: parent.width * backend.tcpFlowRatio
                                        height: parent.height
                                        color: win.cyanColor
                                    }
                                }

                                Item { Layout.fillWidth: true }

                                Button {
                                    text: qsTr("Filter: %1").arg(backend.flowsFilter.toUpperCase())
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.cycleFlowsFilter()
                                }
                                Button {
                                    text: qsTr("Refresh")
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.refreshFlows()
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                radius: win.cardRadius
                                color: win.surfaceColor
                                border.color: win.borderColor

                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 10
                                    spacing: 6

                                    RowLayout {
                                        Layout.fillWidth: true
                                        Layout.leftMargin: 10
                                        Layout.rightMargin: 10
                                        spacing: 10
                                        Label { Layout.preferredWidth: 54; text: qsTr("Proto"); font.pixelSize: 11; font.bold: true; color: win.mutedColor }
                                        Label { Layout.preferredWidth: 54; text: qsTr("Port"); font.pixelSize: 11; font.bold: true; color: win.mutedColor }
                                        Label { Layout.fillWidth: true; text: qsTr("Destination"); font.pixelSize: 11; font.bold: true; color: win.mutedColor }
                                        Label { Layout.preferredWidth: 110; text: qsTr("Process"); font.pixelSize: 11; font.bold: true; color: win.mutedColor }
                                        Label { Layout.preferredWidth: 130; text: qsTr("Traffic"); font.pixelSize: 11; font.bold: true; color: win.mutedColor }
                                        Label { Layout.preferredWidth: 64; text: "" }
                                    }

                                    Rectangle { Layout.fillWidth: true; Layout.preferredHeight: 1; color: win.borderColor }

                                    ListView {
                                        id: flowsList
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        clip: true
                                        spacing: 4
                                        model: backend.flows

                                        delegate: Rectangle {
                                            required property var modelData
                                            width: ListView.view.width
                                            height: 36
                                            radius: win.chipRadius
                                            color: win.railColor

                                            RowLayout {
                                                anchors.fill: parent
                                                anchors.leftMargin: 10
                                                anchors.rightMargin: 8
                                                spacing: 10

                                                Label {
                                                    Layout.preferredWidth: 54
                                                    text: modelData.network
                                                    font.pixelSize: 11
                                                    font.bold: true
                                                    color: modelData.network === "TCP" ? win.cyanColor : win.purpleColor
                                                }
                                                Label {
                                                    Layout.preferredWidth: 54
                                                    text: modelData.port
                                                    font.pixelSize: 11
                                                    color: win.mutedColor
                                                }
                                                Label {
                                                    Layout.fillWidth: true
                                                    text: modelData.host
                                                    font.pixelSize: 12
                                                    color: win.brightColor
                                                    elide: Text.ElideRight
                                                }
                                                Label {
                                                    Layout.preferredWidth: 110
                                                    text: modelData.process
                                                    font.pixelSize: 11
                                                    color: win.yellowColor
                                                    elide: Text.ElideRight
                                                }
                                                Label {
                                                    Layout.preferredWidth: 130
                                                    text: modelData.trafficText
                                                    font.pixelSize: 11
                                                    color: win.greenColor
                                                }
                                                Button {
                                                    Layout.preferredWidth: 60
                                                    leftPadding: 6
                                                    rightPadding: 6
                                                    topPadding: 2
                                                    bottomPadding: 2
                                                    font.pixelSize: 12
                                                    text: qsTr("Kill")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: backend.killFlow(modelData.id)
                                                }
                                            }
                                        }
                                    }
                                }

                                Label {
                                    anchors.centerIn: parent
                                    visible: flowsList.count === 0
                                    text: qsTr("No active flows captured yet. Connect a tunnel or press Refresh.")
                                    color: win.mutedColor
                                }
                            }
                        }
                    }

                    // ═══════════════ PAGE 3: ROUTING & SPLIT TUNNELING ═══════════════
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 18
                            spacing: 12

                            Label {
                                text: qsTr("Routing Presets")
                                font.pixelSize: 15
                                font.bold: true
                                color: win.brightColor
                            }

                            GridLayout {
                                Layout.fillWidth: true
                                columns: 4
                                columnSpacing: 10
                                rowSpacing: 8

                                Repeater {
                                    model: [
                                        { key: "bypass_lan", label: qsTr("Bypass LAN") },
                                        { key: "block_ads", label: qsTr("Block Ads") },
                                        { key: "direct_domestic", label: qsTr("Direct Domestic") },
                                        { key: "proxy_all", label: qsTr("Global Proxy") },
                                        { key: "tls_fragment", label: qsTr("TLS Fragment") },
                                        { key: "ipv6", label: qsTr("IPv6 Stack") },
                                        { key: "fake_dns", label: qsTr("FakeDNS") }
                                    ]
                                    delegate: Rectangle {
                                        id: presetCard
                                        required property var modelData
                                        readonly property bool on: Boolean(backend.routingPresets[modelData.key])
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: 42
                                        radius: win.chipRadius
                                        color: presetCard.on ? theme.colors.selection : win.surfaceColor
                                        border.color: presetCard.on ? theme.accent : win.borderColor

                                        RowLayout {
                                            anchors.fill: parent
                                            anchors.leftMargin: 12
                                            anchors.rightMargin: 10
                                            Label {
                                                Layout.fillWidth: true
                                                text: presetCard.modelData.label
                                                font.pixelSize: 12
                                                font.bold: presetCard.on
                                                color: presetCard.on ? win.brightColor : win.mutedColor
                                            }
                                            Rectangle {
                                                Layout.preferredWidth: 9
                                                Layout.preferredHeight: 9
                                                radius: 5
                                                color: presetCard.on ? win.greenColor : win.borderColor
                                            }
                                        }
                                        MouseArea {
                                            anchors.fill: parent
                                            cursorShape: Qt.PointingHandCursor
                                            onClicked: backend.togglePreset(presetCard.modelData.key)
                                        }
                                    }
                                }
                            }

                            // Inline route explainer
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 8

                                TextField {
                                    id: explainField
                                    Layout.fillWidth: true
                                    placeholderText: qsTr("Explain route for domain, IP, or process (e.g. youtube.com)…")
                                    onAccepted: backend.explainRoute(text)
                                }
                                Button {
                                    text: qsTr("Explain")
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.explainRoute(explainField.text)
                                }
                                Button {
                                    id: addRuleBtn
                                    text: qsTr("+ Add Rule")
                                    highlighted: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: addRuleDialog.open()
                                    contentItem: Label {
                                        text: addRuleBtn.text
                                        font: addRuleBtn.font
                                        color: theme.accentForeground
                                        horizontalAlignment: Text.AlignHCenter
                                        verticalAlignment: Text.AlignVCenter
                                    }
                                }
                            }

                            Label {
                                visible: backend.routeExplainText !== ""
                                Layout.fillWidth: true
                                text: backend.routeExplainText
                                font.pixelSize: 12
                                font.bold: true
                                color: win.cyanColor
                                wrapMode: Text.Wrap
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                radius: win.cardRadius
                                color: win.surfaceColor
                                border.color: win.borderColor

                                ListView {
                                    id: rulesListView
                                    anchors.fill: parent
                                    anchors.margins: 8
                                    clip: true
                                    spacing: 6
                                    model: backend.customRules

                                    delegate: Rectangle {
                                        required property int index
                                        required property var modelData
                                        width: ListView.view.width
                                        height: 48
                                        radius: win.chipRadius
                                        color: win.railColor
                                        border.color: win.borderColor

                                        RowLayout {
                                            anchors.fill: parent
                                            anchors.leftMargin: 10
                                            anchors.rightMargin: 10
                                            spacing: 10

                                            Switch {
                                                scale: 0.85
                                                checked: modelData.enabled
                                                focusPolicy: Qt.NoFocus
                                                onToggled: backend.toggleRule(index)
                                            }
                                            Label {
                                                Layout.preferredWidth: 140
                                                text: modelData.id
                                                font.pixelSize: 12
                                                font.bold: true
                                                color: win.brightColor
                                                elide: Text.ElideRight
                                            }
                                            Rectangle {
                                                Layout.preferredHeight: 20
                                                Layout.preferredWidth: 64
                                                radius: win.chipRadius
                                                color: win.surfaceColor
                                                Label {
                                                    anchors.centerIn: parent
                                                    text: modelData.action
                                                    font.pixelSize: 10
                                                    font.bold: true
                                                    color: modelData.action === "DIRECT"
                                                               ? win.greenColor
                                                               : (modelData.action === "BLOCK" ? win.redColor : win.cyanColor)
                                                }
                                            }
                                            Label {
                                                Layout.fillWidth: true
                                                text: modelData.matchers || modelData.description
                                                font.pixelSize: 11
                                                color: win.mutedColor
                                                elide: Text.ElideRight
                                            }
                                            Button {
                                                text: qsTr("Delete")
                                                flat: true
                                                Material.roundedScale: theme.radius
                                                focusPolicy: Qt.NoFocus
                                                onClicked: backend.removeRule(index)
                                            }
                                        }
                                    }
                                }

                                Label {
                                    anchors.centerIn: parent
                                    visible: rulesListView.count === 0
                                    text: qsTr("No custom rules yet. Click + Add Rule to bypass domains or apps.")
                                    color: win.mutedColor
                                }
                            }
                        }
                    }

                    // ═══════════════ PAGE 4: SUBSCRIPTIONS ═══════════════
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 18
                            spacing: 12

                            RowLayout {
                                Layout.fillWidth: true
                                Label {
                                    text: qsTr("Remote Subscriptions")
                                    font.pixelSize: 16
                                    font.bold: true
                                    color: win.brightColor
                                }
                                Item { Layout.fillWidth: true }
                                Button {
                                    text: qsTr("Sync All")
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.syncAllSubscriptions()
                                }
                                Button {
                                    id: addSubBtn
                                    text: qsTr("+ Add Subscription")
                                    highlighted: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: importDialog.open()
                                    contentItem: Label {
                                        text: addSubBtn.text
                                        font: addSubBtn.font
                                        color: theme.accentForeground
                                        horizontalAlignment: Text.AlignHCenter
                                        verticalAlignment: Text.AlignVCenter
                                    }
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                radius: win.cardRadius
                                color: win.surfaceColor
                                border.color: win.borderColor

                                ListView {
                                    id: subsListView
                                    anchors.fill: parent
                                    anchors.margins: 10
                                    clip: true
                                    spacing: 10
                                    model: backend.subscriptions

                                    delegate: Rectangle {
                                        required property var modelData
                                        width: ListView.view.width
                                        height: 82
                                        radius: win.chipRadius
                                        color: win.railColor
                                        border.color: modelData.error !== "" ? win.redColor : win.borderColor

                                        RowLayout {
                                            anchors.fill: parent
                                            anchors.margins: 12
                                            spacing: 14

                                            ColumnLayout {
                                                Layout.fillWidth: true
                                                spacing: 4

                                                RowLayout {
                                                    spacing: 10
                                                    Label {
                                                        text: modelData.name
                                                        font.pixelSize: 14
                                                        font.bold: true
                                                        color: win.brightColor
                                                    }
                                                    Label {
                                                        text: qsTr("%Ln nodes", "", modelData.count)
                                                        font.pixelSize: 11
                                                        font.bold: true
                                                        color: win.greenColor
                                                    }
                                                    Label {
                                                        text: qsTr("Updated %1").arg(modelData.updatedText)
                                                        font.pixelSize: 11
                                                        color: win.mutedColor
                                                    }
                                                }

                                                Label {
                                                    Layout.fillWidth: true
                                                    text: modelData.error !== "" ? ("Error: " + modelData.error) : modelData.url
                                                    font.pixelSize: 11
                                                    color: modelData.error !== "" ? win.redColor : win.blueColor
                                                    elide: Text.ElideRight
                                                }

                                                RowLayout {
                                                    visible: modelData.hasQuota
                                                    Layout.fillWidth: true
                                                    spacing: 10

                                                    Rectangle {
                                                        Layout.preferredWidth: 180
                                                        Layout.preferredHeight: 6
                                                        radius: 3
                                                        color: win.surfaceColor
                                                        clip: true
                                                        Rectangle {
                                                            width: parent.width * modelData.quotaRatio
                                                            height: parent.height
                                                            color: modelData.quotaRatio > 0.85 ? win.redColor : win.cyanColor
                                                        }
                                                    }
                                                    Label {
                                                        text: modelData.quotaText
                                                        font.pixelSize: 11
                                                        color: win.mutedColor
                                                    }
                                                }
                                            }

                                            Button {
                                                text: qsTr("Sync")
                                                flat: true
                                                Material.roundedScale: theme.radius
                                                focusPolicy: Qt.NoFocus
                                                onClicked: backend.syncSubscription(modelData.id)
                                            }
                                            Button {
                                                text: qsTr("Delete")
                                                flat: true
                                                Material.roundedScale: theme.radius
                                                focusPolicy: Qt.NoFocus
                                                onClicked: backend.removeSubscription(modelData.id)
                                            }
                                        }
                                    }
                                }

                                Label {
                                    anchors.centerIn: parent
                                    visible: subsListView.count === 0
                                    text: qsTr("No remote subscriptions configured.")
                                    color: win.mutedColor
                                }
                            }
                        }
                    }

                    // ═══════════════ PAGE 5: DIAGNOSTICS & LOGS ═══════════════
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 18
                            spacing: 12

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 8

                                Repeater {
                                    model: [
                                        { idx: 0, label: qsTr("Security & Speed") },
                                        { idx: 1, label: qsTr("Analytics & Cores") },
                                        { idx: 2, label: qsTr("Core Logs") }
                                    ]
                                    delegate: Button {
                                        id: diagTabBtn
                                        required property var modelData
                                        text: modelData.label
                                        flat: win.diagTab !== modelData.idx
                                        highlighted: win.diagTab === modelData.idx
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: win.diagTab = modelData.idx
                                        contentItem: Label {
                                            text: diagTabBtn.text
                                            font: diagTabBtn.font
                                            color: win.diagTab === diagTabBtn.modelData.idx ? theme.accentForeground : theme.foreground
                                            horizontalAlignment: Text.AlignHCenter
                                            verticalAlignment: Text.AlignVCenter
                                        }
                                    }
                                }
                                Item { Layout.fillWidth: true }
                            }

                            StackLayout {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                currentIndex: win.diagTab

                                // Sub-tab 0: Leak Audit + Speed Benchmark
                                Item {
                                    RowLayout {
                                        anchors.fill: parent
                                        spacing: 14

                                        // Leak Audit Card
                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            radius: win.cardRadius
                                            color: win.surfaceColor
                                            border.color: win.borderColor

                                            ColumnLayout {
                                                anchors.fill: parent
                                                anchors.margins: 16
                                                spacing: 10

                                                RowLayout {
                                                    Layout.fillWidth: true
                                                    Label { text: qsTr("Leak Perimeter Audit"); font.pixelSize: 15; font.bold: true; color: win.brightColor }
                                                    Item { Layout.fillWidth: true }
                                                    Button {
                                                        text: qsTr("Baseline IP")
                                                        flat: true
                                                        Material.roundedScale: theme.radius
                                                        focusPolicy: Qt.NoFocus
                                                        onClicked: backend.refreshBaselineIp()
                                                    }
                                                    Button {
                                                        id: runLeakBtn
                                                        text: backend.leakReport.running ? qsTr("Auditing…") : qsTr("Run Audit")
                                                        highlighted: true
                                                        Material.roundedScale: theme.radius
                                                        focusPolicy: Qt.NoFocus
                                                        enabled: !backend.leakReport.running
                                                        onClicked: backend.runLeakTest()
                                                        contentItem: Label {
                                                            text: runLeakBtn.text
                                                            font: runLeakBtn.font
                                                            color: theme.accentForeground
                                                            horizontalAlignment: Text.AlignHCenter
                                                            verticalAlignment: Text.AlignVCenter
                                                        }
                                                    }
                                                }

                                                Label {
                                                    visible: Boolean(backend.leakReport.ran)
                                                    Layout.fillWidth: true
                                                    text: String(backend.leakReport.details || "")
                                                    font.pixelSize: 12
                                                    font.bold: true
                                                    color: backend.leakReport.isSecure ? win.greenColor : win.yellowColor
                                                    wrapMode: Text.Wrap
                                                }

                                                RowLayout {
                                                    visible: Boolean(backend.leakReport.ran)
                                                    spacing: 16
                                                    Label { text: qsTr("ISP Base: %1").arg(backend.leakReport.realIp || "—"); font.pixelSize: 11; color: win.mutedColor }
                                                    Label { text: qsTr("Exit IP: %1").arg(backend.leakReport.exitIp || "—"); font.pixelSize: 11; font.bold: true; color: win.greenColor }
                                                }

                                                ListView {
                                                    Layout.fillWidth: true
                                                    Layout.fillHeight: true
                                                    clip: true
                                                    spacing: 6
                                                    model: backend.leakReport.checks || []
                                                    delegate: Rectangle {
                                                        required property var modelData
                                                        width: ListView.view.width
                                                        height: 44
                                                        radius: win.chipRadius
                                                        color: win.railColor
                                                        RowLayout {
                                                            anchors.fill: parent
                                                            anchors.leftMargin: 10
                                                            anchors.rightMargin: 10
                                                            spacing: 10
                                                            Rectangle {
                                                                Layout.preferredWidth: 46
                                                                Layout.preferredHeight: 20
                                                                radius: win.chipRadius
                                                                color: modelData.passed ? win.greenColor : win.redColor
                                                                Label {
                                                                    anchors.centerIn: parent
                                                                    text: modelData.passed ? "PASS" : "FAIL"
                                                                    font.pixelSize: 10
                                                                    font.bold: true
                                                                    color: theme.accentForeground
                                                                }
                                                            }
                                                            ColumnLayout {
                                                                Layout.fillWidth: true
                                                                spacing: 1
                                                                Label { text: modelData.name; font.pixelSize: 12; font.bold: true; color: win.brightColor }
                                                                Label { text: modelData.details; font.pixelSize: 10; color: win.mutedColor; elide: Text.ElideRight; Layout.fillWidth: true }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        // Speed Benchmark Card
                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            radius: win.cardRadius
                                            color: win.surfaceColor
                                            border.color: win.borderColor

                                            ColumnLayout {
                                                anchors.fill: parent
                                                anchors.margins: 16
                                                spacing: 12

                                                RowLayout {
                                                    Layout.fillWidth: true
                                                    Label { text: qsTr("Bandwidth Benchmark"); font.pixelSize: 15; font.bold: true; color: win.brightColor }
                                                    Item { Layout.fillWidth: true }
                                                    Button {
                                                        id: runSpeedBtn
                                                        text: backend.speedReport.running ? qsTr("Measuring…") : qsTr("Run Speed Test")
                                                        highlighted: true
                                                        Material.roundedScale: theme.radius
                                                        focusPolicy: Qt.NoFocus
                                                        enabled: !backend.speedReport.running
                                                        onClicked: backend.runSpeedTest()
                                                        contentItem: Label {
                                                            text: runSpeedBtn.text
                                                            font: runSpeedBtn.font
                                                            color: theme.accentForeground
                                                            horizontalAlignment: Text.AlignHCenter
                                                            verticalAlignment: Text.AlignVCenter
                                                        }
                                                    }
                                                }

                                                ColumnLayout {
                                                    visible: Boolean(backend.speedReport.ran) && !backend.speedReport.error
                                                    Layout.fillWidth: true
                                                    spacing: 12

                                                    Label {
                                                        text: String(backend.speedReport.tier || "")
                                                        font.pixelSize: 13
                                                        font.bold: true
                                                        color: win.greenColor
                                                    }

                                                    // Download gauge
                                                    ColumnLayout {
                                                        Layout.fillWidth: true
                                                        spacing: 4
                                                        RowLayout {
                                                            Layout.fillWidth: true
                                                            Label { text: qsTr("Download"); font.pixelSize: 12; color: win.mutedColor }
                                                            Item { Layout.fillWidth: true }
                                                            Label {
                                                                text: Number(backend.speedReport.mbps || 0).toFixed(2) + " Mbps (" + Number(backend.speedReport.mbs || 0).toFixed(2) + " MB/s)"
                                                                font.pixelSize: 13
                                                                font.bold: true
                                                                color: win.greenColor
                                                            }
                                                        }
                                                        Rectangle {
                                                            Layout.fillWidth: true
                                                            Layout.preferredHeight: 10
                                                            radius: 5
                                                            color: win.railColor
                                                            clip: true
                                                            Rectangle {
                                                                width: parent.width * Math.min(1.0, Number(backend.speedReport.mbps || 0) / 250.0)
                                                                height: parent.height
                                                                color: win.greenColor
                                                            }
                                                        }
                                                    }

                                                    // Upload gauge
                                                    ColumnLayout {
                                                        Layout.fillWidth: true
                                                        spacing: 4
                                                        RowLayout {
                                                            Layout.fillWidth: true
                                                            Label { text: qsTr("Upload"); font.pixelSize: 12; color: win.mutedColor }
                                                            Item { Layout.fillWidth: true }
                                                            Label {
                                                                text: Number(backend.speedReport.uploadMbps || -1) >= 0
                                                                          ? Number(backend.speedReport.uploadMbps).toFixed(2) + " Mbps (" + Number(backend.speedReport.uploadMbs || 0).toFixed(2) + " MB/s)"
                                                                          : "—"
                                                                font.pixelSize: 13
                                                                font.bold: true
                                                                color: win.purpleColor
                                                            }
                                                        }
                                                        Rectangle {
                                                            Layout.fillWidth: true
                                                            Layout.preferredHeight: 10
                                                            radius: 5
                                                            color: win.railColor
                                                            clip: true
                                                            Rectangle {
                                                                width: parent.width * Math.min(1.0, Math.max(0.0, Number(backend.speedReport.uploadMbps || 0)) / 120.0)
                                                                height: parent.height
                                                                color: win.purpleColor
                                                            }
                                                        }
                                                    }

                                                    RowLayout {
                                                        Layout.fillWidth: true
                                                        spacing: 18
                                                        Label {
                                                            text: qsTr("Loaded RTT: %1 ms").arg(Number(backend.speedReport.loadedLatencyMs || 0))
                                                            font.pixelSize: 12
                                                            color: win.cyanColor
                                                        }
                                                        Label {
                                                            text: qsTr("Transferred: %1").arg(backend.speedReport.bytesText || "—")
                                                            font.pixelSize: 12
                                                            color: win.mutedColor
                                                        }
                                                    }
                                                }

                                                Label {
                                                    visible: !backend.speedReport.ran && !backend.speedReport.running
                                                    text: qsTr("Click Run Speed Test to measure multi-stream download, upload, and loaded latency.")
                                                    color: win.mutedColor
                                                    wrapMode: Text.Wrap
                                                    Layout.fillWidth: true
                                                }

                                                Item { Layout.fillHeight: true }
                                            }
                                        }
                                    }
                                }

                                // Sub-tab 1: Analytics & Core Doctor
                                Item {
                                    RowLayout {
                                        anchors.fill: parent
                                        spacing: 14

                                        // Traffic Analytics
                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            radius: win.cardRadius
                                            color: win.surfaceColor
                                            border.color: win.borderColor

                                            ColumnLayout {
                                                anchors.fill: parent
                                                anchors.margins: 16
                                                spacing: 10

                                                Label { text: qsTr("Cumulative Bandwidth"); font.pixelSize: 15; font.bold: true; color: win.brightColor }
                                                RowLayout {
                                                    spacing: 20
                                                    Label { text: "↓ " + (backend.analytics.totalRxText || "0 B"); font.pixelSize: 18; font.bold: true; color: win.cyanColor }
                                                    Label { text: "↑ " + (backend.analytics.totalTxText || "0 B"); font.pixelSize: 18; font.bold: true; color: win.purpleColor }
                                                }
                                                Rectangle { Layout.fillWidth: true; Layout.preferredHeight: 1; color: win.borderColor }
                                                Label { text: qsTr("Top Nodes by Volume"); font.pixelSize: 12; font.bold: true; color: win.mutedColor }

                                                ListView {
                                                    Layout.fillWidth: true
                                                    Layout.fillHeight: true
                                                    clip: true
                                                    spacing: 8
                                                    model: backend.analytics.topNodes || []
                                                    delegate: ColumnLayout {
                                                        required property var modelData
                                                        width: ListView.view.width
                                                        spacing: 3
                                                        RowLayout {
                                                            Layout.fillWidth: true
                                                            Label { Layout.fillWidth: true; text: modelData.name; font.pixelSize: 12; font.bold: true; color: win.brightColor; elide: Text.ElideRight }
                                                            Label { text: "↓ " + modelData.rxText + "  ↑ " + modelData.txText; font.pixelSize: 11; color: win.mutedColor }
                                                        }
                                                        Rectangle {
                                                            Layout.fillWidth: true
                                                            Layout.preferredHeight: 6
                                                            radius: 3
                                                            color: win.railColor
                                                            clip: true
                                                            Rectangle {
                                                                width: parent.width * modelData.ratio
                                                                height: parent.height
                                                                color: win.cyanColor
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        // Core Doctor
                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            radius: win.cardRadius
                                            color: win.surfaceColor
                                            border.color: win.borderColor

                                            ColumnLayout {
                                                anchors.fill: parent
                                                anchors.margins: 16
                                                spacing: 10

                                                RowLayout {
                                                    Layout.fillWidth: true
                                                    Label { text: qsTr("Core Engines (sing-box + Xray)"); font.pixelSize: 15; font.bold: true; color: win.brightColor }
                                                    Item { Layout.fillWidth: true }
                                                    Button {
                                                        text: qsTr("Update Xray")
                                                        flat: true
                                                        Material.roundedScale: theme.radius
                                                        focusPolicy: Qt.NoFocus
                                                        onClicked: backend.updateXrayCore()
                                                    }
                                                }

                                                Label {
                                                    text: backend.coreDoctor.healthy ? qsTr("All cores healthy and ready") : qsTr("Issues detected — see details below")
                                                    font.pixelSize: 12
                                                    font.bold: true
                                                    color: backend.coreDoctor.healthy ? win.greenColor : win.yellowColor
                                                }

                                                Rectangle {
                                                    Layout.fillWidth: true
                                                    Layout.preferredHeight: 64
                                                    radius: win.chipRadius
                                                    color: win.railColor
                                                    ColumnLayout {
                                                        anchors.fill: parent
                                                        anchors.margins: 10
                                                        spacing: 2
                                                        Label { text: "sing-box  " + (backend.coreDoctor.singboxVersion || "—"); font.pixelSize: 13; font.bold: true; color: win.cyanColor }
                                                        Label { text: String(backend.coreDoctor.singboxPath || "—"); font.pixelSize: 11; color: win.mutedColor; elide: Text.ElideMiddle; Layout.fillWidth: true }
                                                    }
                                                }

                                                Rectangle {
                                                    Layout.fillWidth: true
                                                    Layout.preferredHeight: 64
                                                    radius: win.chipRadius
                                                    color: win.railColor
                                                    ColumnLayout {
                                                        anchors.fill: parent
                                                        anchors.margins: 10
                                                        spacing: 2
                                                        Label { text: "Xray-core  " + (backend.coreDoctor.xrayVersion || "—"); font.pixelSize: 13; font.bold: true; color: win.greenColor }
                                                        Label { text: String(backend.coreDoctor.xrayPath || "—"); font.pixelSize: 11; color: win.mutedColor; elide: Text.ElideMiddle; Layout.fillWidth: true }
                                                    }
                                                }

                                                Repeater {
                                                    model: backend.coreDoctor.issues || []
                                                    delegate: Label {
                                                        required property string modelData
                                                        Layout.fillWidth: true
                                                        text: "⚠ " + modelData
                                                        font.pixelSize: 11
                                                        color: win.yellowColor
                                                        wrapMode: Text.Wrap
                                                    }
                                                }

                                                Item { Layout.fillHeight: true }
                                            }
                                        }
                                    }
                                }

                                // Sub-tab 2: Live Core Logs
                                Item {
                                    Rectangle {
                                        anchors.fill: parent
                                        radius: win.cardRadius
                                        color: win.surfaceColor
                                        border.color: win.borderColor

                                        ColumnLayout {
                                            anchors.fill: parent
                                            anchors.margins: 12
                                            spacing: 8

                                            RowLayout {
                                                Layout.fillWidth: true
                                                Label {
                                                    text: backend.logsPaused ? qsTr("Core Logs (Paused)") : qsTr("Core Logs (Live)")
                                                    font.pixelSize: 13
                                                    font.bold: true
                                                    color: win.brightColor
                                                }
                                                Item { Layout.fillWidth: true }
                                                Button {
                                                    text: backend.logsPaused ? qsTr("Resume") : qsTr("Pause")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: backend.toggleLogsPaused()
                                                }
                                                Button {
                                                    text: qsTr("Copy All")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: backend.copyText(backend.logs.join("\n"))
                                                }
                                                Button {
                                                    text: qsTr("Clear")
                                                    flat: true
                                                    Material.roundedScale: theme.radius
                                                    focusPolicy: Qt.NoFocus
                                                    onClicked: backend.clearLogs()
                                                }
                                            }

                                            ListView {
                                                Layout.fillWidth: true
                                                Layout.fillHeight: true
                                                clip: true
                                                spacing: 3
                                                model: backend.logs
                                                delegate: Label {
                                                    required property string modelData
                                                    width: ListView.view.width
                                                    text: modelData
                                                    font.family: "monospace"
                                                    font.pixelSize: 11
                                                    wrapMode: Text.Wrap
                                                    color: modelData.indexOf("ERR") >= 0 || modelData.indexOf("error") >= 0
                                                               ? win.redColor
                                                               : (modelData.indexOf("OK") >= 0 ? win.greenColor
                                                                  : (modelData.indexOf("NET") >= 0 ? win.cyanColor : theme.foreground))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Floating Toast Notification
        Rectangle {
            visible: backend.toastVisible
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.margins: 18
            width: Math.min(540, Math.max(200, toastRow.implicitWidth + 28))
            height: Math.max(38, toastRow.implicitHeight + 18)
            radius: win.chipRadius
            color: win.surfaceColor
            border.color: backend.toastOk ? win.greenColor : win.redColor
            border.width: 1

            RowLayout {
                id: toastRow
                anchors.fill: parent
                anchors.leftMargin: 14
                anchors.rightMargin: 14
                anchors.topMargin: 8
                anchors.bottomMargin: 8
                spacing: 8
                Rectangle {
                    Layout.preferredWidth: 8
                    Layout.preferredHeight: 8
                    radius: 4
                    color: backend.toastOk ? win.greenColor : win.redColor
                }
                Label {
                    Layout.fillWidth: true
                    Layout.maximumWidth: 486
                    text: backend.toastMessage
                    font.pixelSize: 12
                    font.bold: true
                    color: win.brightColor
                    wrapMode: Text.WordWrap
                    maximumLineCount: 3
                    elide: Text.ElideRight
                }
            }
            MouseArea {
                anchors.fill: parent
                onClicked: backend.dismissToast()
            }
        }
    }

    // ─────────────────── Dialogs & Popups ───────────────────

    Dialog {
        id: importDialog
        objectName: "importDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        title: qsTr("Import Profile or Subscription")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: win.cardRadius
        }
        standardButtons: Dialog.Ok | Dialog.Cancel
        onOpened: {
            importField.text = ""
            importField.forceActiveFocus()
        }
        onAccepted: backend.importPayload(importField.text)

        ColumnLayout {
            implicitWidth: 460
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                text: qsTr("Paste VLESS, VMess, Trojan, SS, Hysteria2, TUIC, AnyTLS, Clash YAML, raw JSON, local file path, or subscription URL:")
                font.pixelSize: 12
                color: win.mutedColor
                wrapMode: Text.Wrap
            }

            TextField {
                id: importField
                Layout.fillWidth: true
                placeholderText: qsTr("vless://... or https://...")
                onAccepted: importDialog.accept()
            }
        }
    }

    Dialog {
        id: renameDialog
        objectName: "renameDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        title: qsTr("Rename Profile")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: win.cardRadius
        }
        standardButtons: Dialog.Ok | Dialog.Cancel
        onOpened: {
            renameField.text = win.renameTargetName
            renameField.forceActiveFocus()
        }
        onAccepted: backend.renameProfile(win.renameTargetId, renameField.text)

        TextField {
            id: renameField
            implicitWidth: 340
            placeholderText: qsTr("New profile name")
            onAccepted: renameDialog.accept()
        }
    }

    Dialog {
        id: addRuleDialog
        objectName: "addRuleDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        title: qsTr("Add Routing Rule")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: win.cardRadius
        }
        standardButtons: Dialog.Ok | Dialog.Cancel
        onOpened: {
            ruleField.text = ""
            ruleField.forceActiveFocus()
        }
        onAccepted: backend.addRule(ruleField.text)

        ColumnLayout {
            implicitWidth: 380
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                text: qsTr("Examples: example.ir (direct), block:ads.example.com, app:firefox")
                font.pixelSize: 12
                color: win.mutedColor
                wrapMode: Text.Wrap
            }
            TextField {
                id: ruleField
                Layout.fillWidth: true
                placeholderText: qsTr("domain, block:domain, or app:process")
                onAccepted: addRuleDialog.accept()
            }
        }
    }

    Dialog {
        id: reconDialog
        objectName: "reconDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        title: qsTr("Deep Node Reconnaissance")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: win.cardRadius
        }
        standardButtons: Dialog.Close

        ColumnLayout {
            implicitWidth: 460
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                visible: Boolean(backend.reconReport.running)
                text: qsTr("Probing DNS, ASN, GeoIP, RTT jitter, and TLS certificate…")
                color: win.yellowColor
            }
            Label {
                visible: Boolean(backend.reconReport.ran) && String(backend.reconReport.error || "") !== ""
                text: String(backend.reconReport.error || "")
                color: win.redColor
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            GridLayout {
                visible: Boolean(backend.reconReport.ran) && String(backend.reconReport.error || "") === ""
                Layout.fillWidth: true
                columns: 2
                columnSpacing: 14
                rowSpacing: 6

                Label { text: qsTr("Node"); color: win.mutedColor }
                Label { text: String(backend.reconReport.nodeName || "") + " [" + String(backend.reconReport.kind || "") + "]"; font.bold: true; color: win.brightColor }
                Label { text: qsTr("Endpoint"); color: win.mutedColor }
                Label { text: String(backend.reconReport.endpoint || ""); color: win.brightColor }
                Label { text: qsTr("Resolved IPs"); color: win.mutedColor }
                Label { text: String(backend.reconReport.resolvedIps || ""); color: win.greenColor }
                Label { text: qsTr("ASN / Org"); color: win.mutedColor }
                Label { text: String(backend.reconReport.asnOrg || ""); color: win.purpleColor; Layout.fillWidth: true; elide: Text.ElideRight }
                Label { text: qsTr("Location"); color: win.mutedColor }
                Label { text: String(backend.reconReport.location || ""); color: win.cyanColor }
                Label { text: qsTr("Latency"); color: win.mutedColor }
                Label { text: String(backend.reconReport.latencyText || ""); color: win.yellowColor }
                Label { text: qsTr("TLS"); color: win.mutedColor }
                Label { text: String(backend.reconReport.tlsText || ""); color: win.greenColor; Layout.fillWidth: true; elide: Text.ElideRight }
                Label { text: qsTr("Cert Subject"); color: win.mutedColor }
                Label { text: String(backend.reconReport.certSubject || ""); color: theme.foreground; Layout.fillWidth: true; elide: Text.ElideRight }
                Label { text: qsTr("Exit / Colo"); color: win.mutedColor }
                Label { text: String(backend.reconReport.exitIp || "") + " (" + String(backend.reconReport.exitColo || "") + ")"; color: win.greenColor }
            }
        }
    }

    Popup {
        id: helpPopup
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: win.cardRadius
        }

        ColumnLayout {
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                text: qsTr("Keyboard Shortcuts")
                font.pixelSize: 16
                font.bold: true
                color: win.brightColor
                Layout.bottomMargin: 6
            }

            Repeater {
                model: [
                    { keys: "Space", action: qsTr("Toggle connect / disconnect") },
                    { keys: "1 – 6", action: qsTr("Switch dashboard sections") },
                    { keys: "M", action: qsTr("Toggle Tunnel / Proxy mode") },
                    { keys: "K", action: qsTr("Toggle nftables kill-switch shield") },
                    { keys: "A", action: qsTr("Import profile or subscription") },
                    { keys: "T", action: qsTr("Probe latency of all nodes") },
                    { keys: "F", action: qsTr("Cycle failover strategy") },
                    { keys: "/", action: qsTr("Search nodes") },
                    { keys: "?", action: qsTr("Show or hide shortcuts") },
                    { keys: "Q", action: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    spacing: 24

                    Label {
                        Layout.preferredWidth: 72
                        text: modelData.keys
                        color: theme.accent
                        font.bold: true
                    }
                    Label { text: modelData.action }
                }
            }
        }
    }
}
