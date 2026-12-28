"""Small synthetic documents for publication boundary tests."""


def printable_pdf():
    objects=[b'<< /Type /Catalog /Pages 2 0 R >>',
             b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
             b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << >> >>']
    raw=bytearray(b'%PDF-1.4\n'); offsets=[0]
    for number,obj in enumerate(objects,1):
        offsets.append(len(raw)); raw.extend(f'{number} 0 obj\n'.encode()+obj+b'\nendobj\n')
    xref=len(raw)
    raw.extend(f'xref\n0 {len(offsets)}\n'.encode()+b'0000000000 65535 f \n')
    for offset in offsets[1:]: raw.extend(f'{offset:010d} 00000 n \n'.encode())
    raw.extend(f'trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode())
    return bytes(raw)
