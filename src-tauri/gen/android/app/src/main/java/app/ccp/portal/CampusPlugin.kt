package app.ccp.portal

import android.app.Activity
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.InputStream
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.net.URL
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.CertPathValidatorException
import java.security.cert.X509Certificate
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManagerFactory
import org.json.JSONObject
import kotlin.concurrent.thread

@TauriPlugin
class CampusPlugin(activity: Activity) : Plugin(activity) {
    private companion object {
        const val CAMPUS_PORTAL_HOST = "192.168.100.1"
    }

    private val cm = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val prefs = activity.getSharedPreferences("portal", Context.MODE_PRIVATE)
    private val alias = "campus-login"
    private val cipherName = "AES/GCM/NoPadding"
    private val campusCertificate by lazy {
        activity.resources.openRawResource(R.raw.campus_portal).use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    }
    private val campusSocketFactory by lazy {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("campus-portal", campusCertificate)
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(store)
        }
        SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory
    }

    private fun wifiNetworks() = cm.allNetworks.filter {
        cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
    }

    @Command
    fun wifi(invoke: Invoke) {
        val networks = wifiNetworks()
        val wifi = networks.firstOrNull {
            cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        } ?: networks.firstOrNull()
        if (wifi == null) invoke.reject("Join the campus Wi-Fi and try again.")
        else invoke.resolve(JSObject().apply { put("network", wifi.toString()) })
    }

    @Command
    fun request(invoke: Invoke) {
        thread {
            val args = invoke.getArgs()
            val form = args.getString("form", null)
            val stage = if (form == null) "Connectivity check" else "Portal login"
            var host = ""
            try {
                val url = URL(args.getString("url"))
                host = url.host
                val wifi = wifiNetworks().find { it.toString() == args.getString("network") }
                if (wifi == null) {
                    invoke.reject("The Wi-Fi connection changed. Try again.")
                    return@thread
                }
                val connection = wifi.openConnection(url) as HttpURLConnection
                try {
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = 10000
                    connection.readTimeout = 10000
                    connection.useCaches = false
                    if (form != null) {
                        if (connection is HttpsURLConnection && host == CAMPUS_PORTAL_HOST) {
                            useCampusCertificate(connection)
                        }
                        connection.requestMethod = "POST"
                        connection.doOutput = true
                        connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                        val body = form.toByteArray(Charsets.UTF_8)
                        connection.setFixedLengthStreamingMode(body.size)
                        connection.outputStream.use { it.write(body) }
                    }
                    val status = connection.responseCode
                    val body = if (form != null) {
                        val stream = if (status >= 400) connection.errorStream else connection.inputStream
                        readResponse(stream)
                    } else null
                    invoke.resolve(JSObject().apply {
                        put("status", status)
                        put("location", connection.getHeaderField("Location"))
                        put("body", body)
                    })
                } finally {
                    connection.disconnect()
                }
            } catch (e: Exception) {
                invoke.reject("$stage failed at $host. ${requestFailure(e)}")
            }
        }
    }

    private fun useCampusCertificate(connection: HttpsURLConnection) {
        campusCertificate.checkValidity()
        connection.sslSocketFactory = campusSocketFactory
        // The portal presents CN=Captive_Portal and has no IP subject alternative name.
        // Require the exact bundled certificate to identify the server at this address.
        connection.hostnameVerifier = HostnameVerifier { host, session ->
            host == CAMPUS_PORTAL_HOST && session.peerCertificates.firstOrNull() == campusCertificate
        }
    }

    private fun requestFailure(error: Exception): String {
        val certificateFailure = generateSequence<Throwable>(error) { it.cause }.any {
            it is CertificateException || it is CertPathValidatorException || it is SSLPeerUnverifiedException
        }
        if (certificateFailure) return "Android could not verify the HTTPS certificate."
        return when (error) {
            is SSLException -> "Android could not establish a secure HTTPS connection."
            is UnknownHostException -> "The Wi-Fi network could not resolve this host (DNS)."
            is SocketTimeoutException -> "The request timed out on Wi-Fi."
            is ConnectException, is NoRouteToHostException -> "The Wi-Fi network could not reach this host."
            is SecurityException -> "Android blocked access to the Wi-Fi network."
            else -> "Network error (${error.javaClass.simpleName})."
        }
    }

    private fun readResponse(stream: InputStream?): String? {
        return stream?.bufferedReader(Charsets.UTF_8)?.use { reader ->
            // Read enough to recognize portal error messages while keeping memory bounded.
            val buffer = CharArray(4096)
            val remainingLimit = 64 * 1024
            val body = StringBuilder()
            while (body.length < remainingLimit) {
                val count = reader.read(buffer, 0, minOf(buffer.size, remainingLimit - body.length))
                if (count == -1) break
                body.append(buffer, 0, count)
            }
            body.toString()
        }
    }

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            generateKey()
        }
    }

    @Command
    fun write(invoke: Invoke) {
        try {
            val cipher = Cipher.getInstance(cipherName).apply { init(Cipher.ENCRYPT_MODE, key()) }
            val encrypted = cipher.doFinal(invoke.getArgs().getJSONObject("account").toString().toByteArray(Charsets.UTF_8))
            check(prefs.edit().putString("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .putString("data", Base64.encodeToString(encrypted, Base64.NO_WRAP)).commit())
            invoke.resolve()
        } catch (e: Exception) {
            invoke.reject("Could not save the login on this device.")
        }
    }

    @Command
    fun read(invoke: Invoke) {
        try {
            val result = JSObject()
            prefs.getString("data", null)?.let { data ->
                val iv = Base64.decode(prefs.getString("iv", ""), Base64.NO_WRAP)
                val cipher = Cipher.getInstance(cipherName).apply {
                    init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
                }
                result.put("account", JSONObject(String(cipher.doFinal(Base64.decode(data, Base64.NO_WRAP)), Charsets.UTF_8)))
            }
            invoke.resolve(result)
        } catch (e: Exception) {
            invoke.reject("Could not read the saved login on this device.")
        }
    }
}
