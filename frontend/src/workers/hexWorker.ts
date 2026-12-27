// Off-main-thread Web Worker for formatting raw packet bytes into Hex/ASCII/UTF-8 rows.

self.onmessage = (e: MessageEvent<{ bytes: number[]; mode: 'ascii' | 'utf8' }>) => {
  const { bytes, mode } = e.data;
  const rows: Array<{ offset: string; hex: string; text: string }> = [];
  const decoder = mode === 'utf8' ? new TextDecoder('utf-8', { fatal: false }) : null;

  for (let off = 0; off < bytes.length; off += 16) {
    const slice = bytes.slice(off, off + 16);
    const hex = slice.map((b) => b.toString(16).padStart(2, '0')).join(' ');
    const text = decoder
      ? decoder.decode(new Uint8Array(slice)).replace(/[\x00-\x1f\x7f]/g, '·')
      : slice.map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
    rows.push({
      offset: off.toString(16).padStart(4, '0'),
      hex,
      text,
    });
  }
  self.postMessage(rows);
};
