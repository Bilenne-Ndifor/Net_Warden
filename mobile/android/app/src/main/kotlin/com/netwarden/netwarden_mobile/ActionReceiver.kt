package com.netwarden.netwarden_mobile

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Buttons on NetWarden's notifications: Block it / Trust (warnings), Leave / Continue (held sites). */
class ActionReceiver : BroadcastReceiver() {
    companion object {
        const val BLOCK = "com.netwarden.BLOCK"
        const val TRUST = "com.netwarden.TRUST"
        const val LEAVE = "com.netwarden.LEAVE"
        const val CONTINUE = "com.netwarden.CONTINUE"
    }

    override fun onReceive(ctx: Context, intent: Intent) {
        Watchlist.init(ctx)
        try {
            when (intent.action) {
                BLOCK -> intent.getStringExtra("entry")?.let { Watchlist.block(it) }
                TRUST -> intent.getStringExtra("entry")?.let { Watchlist.trust(it) }
                LEAVE -> intent.getStringExtra("id")?.let { Watchlist.answer(it, "leave", false) }
                CONTINUE -> intent.getStringExtra("id")?.let { Watchlist.answer(it, "continue", false) }
            }
        } catch (_: Exception) { }
        ctx.getSystemService(NotificationManager::class.java).cancel(intent.getIntExtra("nid", 0))
    }
}
