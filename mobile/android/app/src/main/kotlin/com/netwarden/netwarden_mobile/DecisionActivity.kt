package com.netwarden.netwarden_mobile

import android.app.Activity
import android.app.AlertDialog
import android.app.NotificationManager
import android.os.Bundle
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.TextView

/**
 * "Dangerous site stopped" dialog: the site stays on hold until the user picks Leave or Continue.
 * Opened from the full-screen / heads-up alert, so it also appears over other apps.
 */
class DecisionActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Watchlist.init(this)
        val id = intent.getStringExtra("id")
        val hit = Watchlist.holds.values.firstOrNull { it.optString("id") == id } ?: Watchlist.holds.values.firstOrNull()
        if (hit == null) { finish(); return }        // already answered
        val who = if (hit.isNull("app")) "An app" else hit.getString("app")
        val listed = if (hit.getString("category") == "custom") "It's on your watchlist."
        else "It's listed as ${hit.getString("category_name").lowercase()} by ${hit.getString("source")}."
        val pad = (20 * resources.displayMetrics.density).toInt()
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad / 2, pad, 0) }
        box.addView(TextView(this).apply {
            text = "$who is trying to open\n${hit.getString("what")}\n\n$listed\n\nSites like this steal passwords and " +
                "card details or install malware. Nothing loads until you choose."
            textSize = 15f
        })
        val remember = CheckBox(this).apply { text = "Remember my choice for this site" }
        box.addView(remember)
        val hid = hit.getString("id")
        fun answer(action: String) {
            Watchlist.answer(hid, action, remember.isChecked)
            getSystemService(NotificationManager::class.java).cancel(hit.getString("entry").hashCode())
            finish()
        }
        AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("⛔ Dangerous site stopped")
            .setView(box)
            .setCancelable(false)
            .setPositiveButton("Leave site") { _, _ -> answer("leave") }
            .setNegativeButton("Continue anyway") { _, _ -> answer("continue") }
            .setOnDismissListener { if (!isFinishing) finish() }
            .show()
    }
}
