import jsQR from 'jsqr';

/** What a QR code held, sorted into the box it belongs in. Nothing in it is opened or paid. */
export type QrContent = { kind: 'upi' | 'link' | 'text'; content: string };

// Big photos are scaled down before reading: jsQR is quick on about 1,600 pixels a side, slow on 12-megapixel photos.
const MAX_SIDE = 1600;

export function sortQr(raw: string): QrContent {
  const content = raw.trim();
  if (/^upi:\/\//i.test(content)) return { kind: 'upi', content };
  if (/^https?:\/\/\S+$/i.test(content)) return { kind: 'link', content };
  return { kind: 'text', content };
}

/** Pixels in, QR text out (null when there is no readable code). Dark-on-light and light-on-dark codes are both tried. */
export function readQrPixels(data: Uint8ClampedArray, width: number, height: number): string | null {
  const found = jsQR(data, width, height, { inversionAttempts: 'attemptBoth' });
  return found?.data ? found.data : null;
}

async function pixels(file: Blob): Promise<ImageData> {
  const url = URL.createObjectURL(file);
  try {
    const image = new Image();
    image.src = url;
    await image.decode();
    const scale = Math.min(1, MAX_SIDE / Math.max(image.naturalWidth, image.naturalHeight));
    const width = Math.max(1, Math.round(image.naturalWidth * scale));
    const height = Math.max(1, Math.round(image.naturalHeight * scale));
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    if (!context) throw new Error('This browser cannot read pictures.');
    context.drawImage(image, 0, 0, width, height);
    return context.getImageData(0, 0, width, height);
  } finally {
    URL.revokeObjectURL(url);
  }
}

/** Read a QR code from a photo or screenshot, on this device. The picture is never uploaded. */
export async function readQrImage(file: Blob): Promise<QrContent | null> {
  const image = await pixels(file);
  const raw = readQrPixels(image.data, image.width, image.height);
  return raw ? sortQr(raw) : null;
}
