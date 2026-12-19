package com.openfreevpn.app.vpn

import android.content.Context
import android.util.Log
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.SetupOptions

/**
 * Ensures io.nekohasekai.libbox.Libbox is initialized once per process.
 */
object LibboxRuntime {
    private const val TAG = "LibboxRuntime"

    @Volatile
    private var initialized = false

    fun ensureSetup(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            val baseDir = context.filesDir.absolutePath
            val cacheDir = context.cacheDir.absolutePath
            val options = SetupOptions().apply {
                basePath = baseDir
                workingPath = baseDir
                tempPath = cacheDir
                fixAndroidStack = true
                logMaxLines = 300
                debug = false
            }
            Libbox.setup(options)
            initialized = true
            Log.i(TAG, "Libbox initialized (sing-box ${Libbox.version()}, ${Libbox.goVersion()})")
        }
    }

    fun checkConfig(configJson: String): Result<Unit> = runCatching {
        Libbox.checkConfig(configJson)
    }
}
