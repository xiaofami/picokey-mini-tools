//! 二维码图片导入：从 PNG/JPEG 图片里解码 `otpauth://` URI。
//!
//! 纯 Rust 解码（`image` 解码图片、`rqrr` 识别二维码），不访问网络、不写文件；
//! 解出的 URI 交给 [`crate::otp::parse_otpauth_uri`] 继续解析。
//! 错误文本只描述图片/二维码结构，不包含 secret。

use crate::{OathError, Result};

/// 从二维码图片字节（PNG/JPEG 等常见格式）解码 `otpauth://` URI。
///
/// 图片可能包含多个二维码；返回第一个以 `otpauth://` 开头的内容。
/// 找到二维码但不是 otpauth 内容、或图片里没有二维码时返回明确错误。
pub fn decode_otpauth_from_image(bytes: &[u8]) -> Result<String> {
    let image = image::load_from_memory(bytes)
        .map_err(|error| OathError::QrCode(format!("无法解码图片：{error}")))?;
    let gray = image.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let mut saw_qr = false;
    for grid in prepared.detect_grids() {
        if let Ok((_metadata, content)) = grid.decode() {
            saw_qr = true;
            let text = content.trim();
            if text.starts_with("otpauth://") {
                return Ok(text.to_owned());
            }
        }
    }
    if saw_qr {
        Err(OathError::QrCode(
            "二维码内容不是 otpauth:// URI".to_owned(),
        ))
    } else {
        Err(OathError::QrCode("图片中未找到可识别的二维码".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 用 qrcode 生成指定文本的 PNG（带 4 模块静区、6 倍放大）。
    fn qr_png(text: &str) -> Vec<u8> {
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
            .unwrap();
        let width = code.width();
        let colors = code.to_colors();
        let scale = 6u32;
        let quiet = 4u32;
        let size = (width as u32 + quiet * 2) * scale;
        let mut img = image::GrayImage::from_pixel(size, size, image::Luma([255]));
        for y in 0..width {
            for x in 0..width {
                if colors[y * width + x] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = (quiet + x as u32) * scale + dx;
                            let py = (quiet + y as u32) * scale + dy;
                            img.put_pixel(px, py, image::Luma([0]));
                        }
                    }
                }
            }
        }
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageLuma8(img)
            .write_to(&mut out, image::ImageFormat::Png)
            .unwrap();
        out.into_inner()
    }

    #[test]
    fn decodes_otpauth_uri_from_png() {
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
        let png = qr_png(uri);
        assert_eq!(decode_otpauth_from_image(&png).unwrap(), uri);
    }

    #[test]
    fn rejects_non_otpauth_qr() {
        let png = qr_png("https://example.com/not-otp");
        let error = decode_otpauth_from_image(&png).unwrap_err();
        assert!(error.to_string().contains("otpauth"), "{error}");
    }

    #[test]
    fn rejects_image_without_qr() {
        let mut img = image::GrayImage::from_pixel(64, 64, image::Luma([255]));
        img.put_pixel(0, 0, image::Luma([0]));
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageLuma8(img)
            .write_to(&mut out, image::ImageFormat::Png)
            .unwrap();
        let error = decode_otpauth_from_image(out.get_ref()).unwrap_err();
        assert!(error.to_string().contains("二维码"), "{error}");
    }

    #[test]
    fn rejects_invalid_image_bytes() {
        let error = decode_otpauth_from_image(b"not an image").unwrap_err();
        assert!(error.to_string().contains("图片"), "{error}");
    }
}
