import QtQuick

Item {
    id: root
    property var primarySeries: []
    property var secondarySeries: []
    property color primaryColor: "#56d4dd"
    property color secondaryColor: "#a28ab5"
    property color gridColor: "#242933"
    property color textColor: "#8b949e"
    property string unit: "rate"
    property bool fillPrimary: true

    onPrimarySeriesChanged: canvas.requestPaint()
    onSecondarySeriesChanged: canvas.requestPaint()
    onPrimaryColorChanged: canvas.requestPaint()
    onSecondaryColorChanged: canvas.requestPaint()
    onGridColorChanged: canvas.requestPaint()
    onTextColorChanged: canvas.requestPaint()
    onWidthChanged: canvas.requestPaint()
    onHeightChanged: canvas.requestPaint()

    function formatAxis(v) {
        if (root.unit === "ms")
            return Math.round(v) + " ms"
        const units = ["B/s", "KB/s", "MB/s", "GB/s"]
        let idx = 0
        let val = Math.max(0, v)
        while (val >= 1024 && idx < 3) {
            val /= 1024
            idx++
        }
        if (idx === 0)
            return Math.round(val) + " B/s"
        return val.toFixed(val >= 10 ? 1 : 2) + " " + units[idx]
    }

    Canvas {
        id: canvas
        anchors.fill: parent
        antialiasing: true
        renderTarget: Canvas.Image

        onPaint: {
            const ctx = getContext("2d")
            ctx.reset()
            const w = width
            const h = height
            if (w < 32 || h < 24)
                return

            const padL = 6
            const padR = 66
            const padT = 10
            const padB = 10
            const plotW = Math.max(12, w - padL - padR)
            const plotH = Math.max(12, h - padT - padB)
            const left = padL
            const right = padL + plotW
            const top = padT
            const bottom = padT + plotH

            const p = root.primarySeries || []
            const s = root.secondarySeries || []
            let maxVal = root.unit === "ms" ? 60.0 : 16384.0
            for (let i = 0; i < p.length; ++i)
                maxVal = Math.max(maxVal, Number(p[i]) || 0)
            for (let j = 0; j < s.length; ++j)
                maxVal = Math.max(maxVal, Number(s[j]) || 0)
            const yMax = maxVal * 1.15

            ctx.font = "10px monospace"
            ctx.textBaseline = "middle"
            ctx.textAlign = "left"
            const ticks = [1.0, 0.5, 0.0]
            for (let t = 0; t < ticks.length; ++t) {
                const ratio = ticks[t]
                const y = bottom - ratio * plotH
                ctx.save()
                ctx.strokeStyle = root.gridColor
                ctx.lineWidth = 1
                ctx.setLineDash([3, 3])
                ctx.beginPath()
                ctx.moveTo(left, y)
                ctx.lineTo(right, y)
                ctx.stroke()
                ctx.restore()

                ctx.fillStyle = root.textColor
                ctx.fillText(root.formatAxis(yMax * ratio), right + 7, y)
            }

            function drawLine(series, col, doFill, lineW) {
                const n = series.length
                if (n < 2)
                    return
                const step = plotW / (n - 1)
                const pts = []
                for (let k = 0; k < n; ++k) {
                    const v = Math.max(0, Math.min(yMax, Number(series[k]) || 0))
                    pts.push({ x: left + k * step, y: bottom - (v / yMax) * plotH })
                }

                if (doFill) {
                    const grad = ctx.createLinearGradient(0, top, 0, bottom)
                    grad.addColorStop(0.0, Qt.rgba(col.r, col.g, col.b, 0.28))
                    grad.addColorStop(1.0, Qt.rgba(col.r, col.g, col.b, 0.02))
                    ctx.beginPath()
                    ctx.moveTo(pts[0].x, pts[0].y)
                    for (let a = 1; a < n; ++a) {
                        const mx = (pts[a - 1].x + pts[a].x) * 0.5
                        ctx.bezierCurveTo(mx, pts[a - 1].y, mx, pts[a].y, pts[a].x, pts[a].y)
                    }
                    ctx.lineTo(pts[n - 1].x, bottom)
                    ctx.lineTo(pts[0].x, bottom)
                    ctx.closePath()
                    ctx.fillStyle = grad
                    ctx.fill()
                }

                ctx.beginPath()
                ctx.moveTo(pts[0].x, pts[0].y)
                for (let b = 1; b < n; ++b) {
                    const mx2 = (pts[b - 1].x + pts[b].x) * 0.5
                    ctx.bezierCurveTo(mx2, pts[b - 1].y, mx2, pts[b].y, pts[b].x, pts[b].y)
                }
                ctx.strokeStyle = col
                ctx.lineWidth = lineW
                ctx.lineCap = "round"
                ctx.lineJoin = "round"
                ctx.stroke()

                const last = pts[n - 1]
                ctx.beginPath()
                ctx.arc(last.x, last.y, 5.5, 0, Math.PI * 2)
                ctx.fillStyle = Qt.rgba(col.r, col.g, col.b, 0.28)
                ctx.fill()
                ctx.beginPath()
                ctx.arc(last.x, last.y, 2.8, 0, Math.PI * 2)
                ctx.fillStyle = col
                ctx.fill()
            }

            drawLine(p, root.primaryColor, root.fillPrimary, 2.1)
            drawLine(s, root.secondaryColor, false, 1.6)
        }
    }
}
