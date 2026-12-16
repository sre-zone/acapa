import { useEffect, useMemo, useRef } from 'react';
import { Empty } from 'antd';
import { BYTES_PER_ROW, byteAscii, byteHex, hexRows } from '../../../lib/hex';
import type { ByteRange } from '../../../lib/tree';

export function HexView({
  bytes,
  highlight,
  scrollRange,
  onSelectByte,
}: {
  bytes: Uint8Array;
  highlight: ByteRange | null;
  scrollRange: ByteRange | null;
  onSelectByte: (index: number) => void;
}) {
  const rows = useMemo(() => hexRows(bytes), [bytes]);
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!scrollRange || !bodyRef.current) return;
    const rowOffset = Math.floor(scrollRange.start / BYTES_PER_ROW) * BYTES_PER_ROW;
    const row = bodyRef.current.querySelector<HTMLElement>(`[data-row-offset="${rowOffset}"]`);
    row?.scrollIntoView({ block: 'nearest' });
  }, [scrollRange]);

  const isHighlighted = (index: number) =>
    highlight !== null && index >= highlight.start && index < highlight.end;

  return (
    <>
      <div className="panel-header">
        <span>十六进制</span>
        <span>{bytes.length} 字节</span>
      </div>
      {bytes.length === 0 ? (
        <div style={{ padding: 24 }}>
          <Empty description="没有原始字节" />
        </div>
      ) : (
        <div className="hex-body" ref={bodyRef}>
          {rows.map((row) => (
            <div className="hex-row" key={row.offset} data-row-offset={row.offset}>
              <span className="hex-offset">{row.offset}</span>
              <span className="hex-bytes">
                {Array.from({ length: BYTES_PER_ROW }, (_, column) => {
                  const index = row.offset + column;
                  const byte = row.bytes[column];
                  if (byte === undefined) {
                    return (
                      <span className="hex-byte empty" key={column}>
                        &nbsp;&nbsp;
                      </span>
                    );
                  }
                  return (
                    <span
                      key={column}
                      data-hex-byte={index}
                      className={`hex-byte${isHighlighted(index) ? ' highlighted' : ''}`}
                      onClick={() => onSelectByte(index)}
                    >
                      {byteHex(byte)}
                    </span>
                  );
                })}
              </span>
              <span className="hex-ascii">
                {Array.from({ length: BYTES_PER_ROW }, (_, column) => {
                  const index = row.offset + column;
                  const byte = row.bytes[column];
                  if (byte === undefined) return <span key={column}>&nbsp;</span>;
                  return (
                    <span
                      key={column}
                      className={`hex-ascii-char${isHighlighted(index) ? ' highlighted' : ''}`}
                      onClick={() => onSelectByte(index)}
                    >
                      {byteAscii(byte)}
                    </span>
                  );
                })}
              </span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
