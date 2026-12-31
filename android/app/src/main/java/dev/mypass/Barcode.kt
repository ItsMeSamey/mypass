package dev.mypass

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.ImageDecoder
import android.net.Uri
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.MultiFormatWriter
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer

internal object Barcode {
    private val supported = listOf(BarcodeFormat.QR_CODE, BarcodeFormat.CODE_128, BarcodeFormat.EAN_13)
    val formats = supported.map { it.name }
    private const val MAX_EDGE = 2048
    private const val MAX_SOURCE = 16 * 1024 * 1024

    private fun valid(format: BarcodeFormat, text: String) = when (format) {
        BarcodeFormat.QR_CODE -> text.length in 1..2000 &&
            text.encodeToByteArray(throwOnInvalidSequence = true).size <= 2000
        BarcodeFormat.CODE_128 -> text.length in 1..80 && text.all { it in ' '..'~' }
        BarcodeFormat.EAN_13 -> text.length == 13 && text.all { it in '0'..'9' } &&
            text.indices.sumOf { text[it].digitToInt() * (if (it % 2 == 0) 1 else 3) } % 10 == 0
        else -> false
    }

    fun infer(value: String) = when {
        valid(BarcodeFormat.EAN_13, value) -> "EAN_13"
        value.isNotEmpty() && value.all { it in ' '..'~' } && value.length <= 80 && "://" !in value -> "CODE_128"
        else -> "QR_CODE"
    }

    fun render(body: String, width: Int, height: Int): Bitmap? = runCatching {
        require(width in 1..MAX_EDGE && height in 1..MAX_EDGE)
        val format = supported.first { it.name == body.substringBefore('\n') }
        val text = body.substringAfter('\n', "")
        require(valid(format, text))
        val hints = mapOf(EncodeHintType.CHARACTER_SET to "UTF-8")
        val matrix = MultiFormatWriter().encode(text, format, width, height, hints)
        val pixels = IntArray(matrix.width * matrix.height) { index ->
            if (matrix[index % matrix.width, index / matrix.width]) Color.BLACK else Color.WHITE
        }
        try { Bitmap.createBitmap(pixels, matrix.width, matrix.height, Bitmap.Config.ARGB_8888) }
        finally { pixels.fill(0) }
    }.getOrNull()

    @JvmOverloads fun decode(context: Context, uri: Uri, authenticator: Boolean = false): String? = runCatching {
        val bytes = requireNotNull(context.contentResolver.openInputStream(uri)).use { it.readNBytes(MAX_SOURCE + 1) }
        try {
            require(bytes.size in 1..MAX_SOURCE)
            val image = ImageDecoder.decodeBitmap(ImageDecoder.createSource(bytes)) { decoder, info, _ ->
                val size = info.size
                require(!info.isAnimated && size.width.toLong() * size.height in 1L..50_000_000L)
                decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                val edge = maxOf(size.width, size.height)
                if (edge > MAX_EDGE) decoder.setTargetSampleSize((edge + MAX_EDGE - 1) / MAX_EDGE)
            }
            try { decode(image, authenticator) } finally { image.recycle() }
        } finally { bytes.fill(0) }
    }.getOrNull()

    @JvmOverloads internal fun decode(image: Bitmap, authenticator: Boolean = false): String? = runCatching {
        val w = image.width
        val h = image.height
        require(w in 1..MAX_EDGE && h in 1..MAX_EDGE)
        val pixels = IntArray(w * h)
        val luminance = try {
            image.getPixels(pixels, 0, w, 0, 0, w, h)
            RGBLuminanceSource(w, h, pixels)
        } finally { pixels.fill(0) }
        val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to if (authenticator) listOf(BarcodeFormat.QR_CODE) else supported, DecodeHintType.TRY_HARDER to true)
        val result = MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(luminance)), hints)
        if (authenticator) require(result.barcodeFormat == BarcodeFormat.QR_CODE && result.text.length in 1..2953)
        else require(valid(result.barcodeFormat, result.text))
        result.barcodeFormat.name + "\n" + result.text
    }.getOrNull()
}
