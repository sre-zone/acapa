import type { ReportFormat } from '../api/report';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface ReportFormatOption {
  format: ReportFormat;
  label: string;
  description: string;
}

const REPORT_FORMAT_DEFS: Array<{ format: ReportFormat; labelKey: MessageKey; descriptionKey: MessageKey }> = [
  {
    format: 'markdown',
    labelKey: 'report.format.markdown.label',
    descriptionKey: 'report.format.markdown.description',
  },
  { format: 'html', labelKey: 'report.format.html.label', descriptionKey: 'report.format.html.description' },
  { format: 'json', labelKey: 'report.format.json.label', descriptionKey: 'report.format.json.description' },
  { format: 'csv', labelKey: 'report.format.csv.label', descriptionKey: 'report.format.csv.description' },
  { format: 'pcap', labelKey: 'report.format.pcap.label', descriptionKey: 'report.format.pcap.description' },
  { format: 'ioc', labelKey: 'report.format.ioc.label', descriptionKey: 'report.format.ioc.description' },
  { format: 'ioccsv', labelKey: 'report.format.ioccsv.label', descriptionKey: 'report.format.ioccsv.description' },
  { format: 'assets', labelKey: 'report.format.assets.label', descriptionKey: 'report.format.assets.description' },
  { format: 'manifest', labelKey: 'report.format.manifest.label', descriptionKey: 'report.format.manifest.description' },
  { format: 'manifestmd', labelKey: 'report.format.manifestmd.label', descriptionKey: 'report.format.manifestmd.description' },
];

export function reportFormats(lang: Lang = 'zh'): ReportFormatOption[] {
  return REPORT_FORMAT_DEFS.map((item) => ({
    format: item.format,
    label: translate(lang, item.labelKey),
    description: translate(lang, item.descriptionKey),
  }));
}

export const REPORT_FORMATS: ReportFormatOption[] = reportFormats('zh');

export function reportFormatLabel(format: ReportFormat, lang: Lang = 'zh'): string {
  const item = REPORT_FORMAT_DEFS.find((entry) => entry.format === format);
  return item ? translate(lang, item.labelKey) : format;
}
