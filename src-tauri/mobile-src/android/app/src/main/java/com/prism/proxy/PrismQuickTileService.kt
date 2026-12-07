package com.prism.proxy

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log

// Android 通知栏快速设置磁贴（Quick Settings Tile，API 24+ 原生支持）：
// 无需打开主界面即可查看 Prism 连接状态 / 出站模式，点击一键启停连接。
class PrismQuickTileService : TileService() {

    companion object {
        private const val TAG = "PrismQuickTile"
    }

    override fun onStartListening() {
        super.onStartListening()
        refreshTileVisual()
    }

    override fun onTileAdded() {
        super.onTileAdded()
        refreshTileVisual()
    }

    override fun onClick() {
        super.onClick()
        val state = PrismVpnBridge.readQuickState(this)
        val desiredAction = if (state.running) "stop" else "toggle"
        Log.i(TAG, "tile clicked: running=${state.running} -> action=$desiredAction")

        // 优先进程内静默执行（内核/桥已就绪且无需再弹系统 VPN 授权时，用户零跳转直接生效）
        if (PrismVpnBridge.tryDispatchQuickActionDirectly(this, desiredAction)) {
            val nextRunning = !state.running
            PrismVpnBridge.saveQuickStateLocal(this, nextRunning, state.outboundMode, state.nodeName)
            refreshTileVisual()
            return
        }

        // 冷启动或尚未授予系统 VPN 权限：唤起 MainActivity 并透传快捷动作
        val intent = Intent(this, MainActivity::class.java).apply {
            action = PrismVpnBridge.ACTION_QUICK_TRIGGER
            putExtra(PrismVpnBridge.EXTRA_QUICK_ACTION, desiredAction)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                val pi = PendingIntent.getActivity(this, 0x7021, intent, flags)
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (t: Throwable) {
            Log.e(TAG, "launch MainActivity from tile failed", t)
            try {
                startActivity(intent)
            } catch (_: Throwable) {
            }
        }
    }

    private fun refreshTileVisual() {
        val tile = qsTile ?: return
        val state = PrismVpnBridge.readQuickState(this)
        tile.label = "Prism"
        tile.state = if (state.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (state.running) {
                val modeLabel = when (state.outboundMode) {
                    "global" -> "全局"
                    "direct" -> "直连"
                    else -> "规则"
                }
                if (state.nodeName.isNotEmpty()) "$modeLabel · ${state.nodeName}" else modeLabel
            } else {
                "未连接"
            }
        }
        try {
            tile.updateTile()
        } catch (t: Throwable) {
            Log.w(TAG, "updateTile failed", t)
        }
    }
}
