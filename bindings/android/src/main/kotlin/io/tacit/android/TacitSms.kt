// Reference Android implementation of Tacit's SMS host interface.
//
// TacitSmsHost sends the SMS Tacit asks for with SmsManager; TacitSmsReceiver
// hands every received data SMS on Tacit's port, and every text SMS with the
// "TC1:" prefix, to the engine. Tacit itself does the segmenting, encryption,
// retransmission, ordering and the cost caps.
//
// The SMS path is off by default: the library must be built with the `sms`
// cargo feature and the network started with FfiNetworkConfig.sms set.
//
// Permissions (see README.md): SEND_SMS, RECEIVE_SMS (and the user's consent;
// Google Play restricts these permissions to apps that qualify).
//
// Usage:
//   TacitSms.engine = engine
//   engine.ffiSetSmsHost(TacitSmsHost(context))
//   engine.ffiStartNetwork(config.copy(sms = FfiSmsConfig(FfiSmsEncoding.DATA, 0, 0, 0, 0, 0L, peers)))

package io.tacit.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Telephony
import android.telephony.SmsManager
import android.util.Log
import io.tacit.sdk.FfiSmsPayload
import io.tacit.sdk.ForeignSmsHost
import io.tacit.sdk.TacitEngine

/** Where received SMS go. Set it before starting the network. */
object TacitSms {
    @Volatile var engine: TacitEngine? = null

    /** Default application port of Tacit data SMS (must match the manifest). */
    const val DATA_PORT: Int = 7464
    const val TEXT_PREFIX: String = "TC1:"
    internal const val ACTION_SENT = "io.tacit.android.SMS_SENT"
}

class TacitSmsHost(private val context: Context) : ForeignSmsHost {
    private companion object {
        const val TAG = "TacitSms"
    }

    private val smsManager: SmsManager? =
        if (Build.VERSION.SDK_INT >= 31) {
            context.getSystemService(SmsManager::class.java)
        } else {
            @Suppress("DEPRECATION")
            SmsManager.getDefault()
        }

    private val hasTelephony =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY_MESSAGING)

    override fun supportsData(): Boolean = hasTelephony && smsManager != null

    override fun supportsText(): Boolean = hasTelephony && smsManager != null

    override fun sendSms(to: String, payload: FfiSmsPayload): String {
        val sms = smsManager ?: return "no SMS service"
        // The sent intent only feeds the log; Tacit's own ACKs decide delivery.
        val sent = PendingIntent.getBroadcast(
            context, 0, Intent(TacitSms.ACTION_SENT).setPackage(context.packageName),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return try {
            when (payload) {
                is FfiSmsPayload.Data ->
                    sms.sendDataMessage(to, null, payload.port.toShort(), payload.bytes, sent, null)
                is FfiSmsPayload.Text -> {
                    // Tacit never produces more than one GSM-7 SMS worth of text.
                    sms.sendTextMessage(to, null, payload.text, sent, null)
                }
            }
            ""
        } catch (e: SecurityException) {
            Log.w(TAG, "SEND_SMS not granted", e)
            "permission denied"
        } catch (e: IllegalArgumentException) {
            "invalid number or payload"
        } catch (e: Exception) {
            Log.w(TAG, "sendSms failed", e)
            e.message ?: e.javaClass.simpleName
        }
    }
}

/**
 * Receives data SMS on Tacit's port (`android.intent.action.DATA_SMS_RECEIVED`,
 * filtered by port in the manifest) and text SMS
 * (`android.provider.Telephony.SMS_RECEIVED`). Text SMS without the Tacit
 * prefix are left alone.
 */
class TacitSmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val engine = TacitSms.engine ?: return
        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        val isData = intent.action == "android.intent.action.DATA_SMS_RECEIVED"
        for (m in messages) {
            val from = m.originatingAddress ?: continue
            val payload = if (isData) {
                val port = intent.data?.port ?: TacitSms.DATA_PORT
                FfiSmsPayload.Data(port.toUShort(), m.userData ?: continue)
            } else {
                val body = m.messageBody ?: continue
                if (!body.trimStart().startsWith(TacitSms.TEXT_PREFIX)) continue
                FfiSmsPayload.Text(body)
            }
            // Non-blocking: Tacit queues the SMS and processes it on its own thread.
            engine.ffiSmsReceived(from, payload)
        }
    }
}
