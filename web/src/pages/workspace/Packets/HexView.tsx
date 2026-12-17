import { useEffect, useMemo, useRef } from 'react';
import { Empty } from 'antd';
import { BYTES_PER_ROW, byteAscii, byteHex, hexRows } from '../../../lib/hex';
import type { ByteRange } from '../../../lib/tree';
import { useI18n } from '../../../i18n';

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
  const { t } = useI18n();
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
        <span>{t('packets.hex.title')}</span>
        <span>{t('packets.hex.bytes', { count: bytes.length })}</span>
      </div>
      {bytes.length === 0 ? (
        <div style={{ padding: 24 }}>
          <Empty description={t('packets.hex.empty')} />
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
