import * as QRCode from "qrcode";

// Preserve the full signed credential; use a 4-module white quiet zone,
// integer source pixels per module and the existing medium error correction.
export function renderAccessQr(token: string): Promise<string> {
  return QRCode.toDataURL(token, {
    margin: 4, scale: 10, errorCorrectionLevel: "M",
    color: { dark: "#000000ff", light: "#ffffffff" }
  });
}