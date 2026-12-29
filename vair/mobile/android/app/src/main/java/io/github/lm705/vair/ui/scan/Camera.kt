package io.github.lm705.vair.ui.scan

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import android.view.SurfaceHolder
import androidx.annotation.RequiresPermission
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import java.io.IOException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.suspendCancellableCoroutine

/** The camera at the back of the phone, or the one there is. Nothing of what it sees is kept. */
class Camera private constructor(private val manager: CameraManager, private val id: String) {
    private val about = manager.getCameraCharacteristics(id)

    /** Of the pictures it can both show and give, the largest that is no more than full HD. */
    val size: Size = about[CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP]!!.let { can ->
        val shown = can.getOutputSizes(SurfaceHolder::class.java).toSet()
        can.getOutputSizes(ImageFormat.YUV_420_888).filter { it in shown && it.width <= 1920 && it.height <= 1080 }.maxBy { it.width * it.height }
    }

    /** How the phone is turned, in degrees, when its picture is upright on the screen. */
    val turned = about[CameraCharacteristics.SENSOR_ORIENTATION] ?: 90

    /** Shows what it sees on [screen] and gives it to [look], a picture after another, until it is cancelled. */
    @RequiresPermission(Manifest.permission.CAMERA)
    suspend fun watch(screen: Surface, look: (LuminanceSource) -> Unit) {
        val lost = CompletableDeferred<Nothing>()
        val pictures = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
        var camera: CameraDevice? = null
        try {
            // Those that come while one is looked at are passed over.
            pictures.setOnImageAvailableListener({ from -> from.acquireLatestImage()?.use { brightness(it) }?.let(look) }, thread)
            camera = open(lost)
            val session = session(camera, listOf(screen, pictures.surface))
            val ask = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
            ask.addTarget(screen)
            ask.addTarget(pictures.surface)
            val sharp = CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE
            if (about[CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES]?.contains(sharp) == true) ask[CaptureRequest.CONTROL_AF_MODE] = sharp
            session.setRepeatingRequest(ask.build(), null, thread)
            lost.await()
        } finally {
            thread.post { // where the pictures are looked at, so not in the middle of one
                pictures.setOnImageAvailableListener(null, null)
                camera?.close()
                pictures.close()
            }
        }
    }

    @RequiresPermission(Manifest.permission.CAMERA)
    private suspend fun open(lost: CompletableDeferred<Nothing>): CameraDevice = suspendCancellableCoroutine { waiting ->
        manager.openCamera(id, object : CameraDevice.StateCallback() {
            override fun onOpened(camera: CameraDevice) = waiting.resume(camera) { _, late, _ -> late.close() }

            override fun onDisconnected(camera: CameraDevice) = gone(camera, "another app took the camera")

            override fun onError(camera: CameraDevice, error: Int) = gone(camera, "camera error $error")

            private fun gone(camera: CameraDevice, why: String) {
                camera.close()
                if (waiting.isActive) waiting.resumeWithException(IOException(why)) else lost.completeExceptionally(IOException(why))
            }
        }, thread)
    }

    private suspend fun session(camera: CameraDevice, targets: List<Surface>): CameraCaptureSession = suspendCancellableCoroutine { waiting ->
        @Suppress("DEPRECATION") // the newer way is not there on Android 8
        camera.createCaptureSession(targets, object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(session: CameraCaptureSession) = waiting.resume(session)

            override fun onConfigureFailed(session: CameraCaptureSession) = waiting.resumeWithException(IOException("the camera refused"))
        }, thread)
    }

    companion object {
        /** One for good: a camera that opens after nobody waits for it any more has to be closed too. */
        private val thread by lazy { Handler(HandlerThread("camera").apply { start() }.looper) }

        fun has(context: Context) = context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)

        fun of(context: Context): Camera {
            val manager = context.getSystemService(CameraManager::class.java)
            val all = manager.cameraIdList
            val back = all.find { manager.getCameraCharacteristics(it)[CameraCharacteristics.LENS_FACING] == CameraCharacteristics.LENS_FACING_BACK }
            return Camera(manager, back ?: all.firstOrNull() ?: throw IOException("no camera"))
        }

        /** The first of the three planes of a picture; the others are its colours. */
        private fun brightness(of: Image): LuminanceSource {
            val plane = of.planes[0]
            val bytes = ByteArray(plane.rowStride * of.height)
            plane.buffer.get(bytes, 0, minOf(bytes.size, plane.buffer.remaining()))
            return PlanarYUVLuminanceSource(bytes, plane.rowStride, of.height, 0, 0, of.width, of.height, false)
        }
    }
}
