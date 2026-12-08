import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
} from 'react';
import {
  Check,
  Code2,
  FileCode,
  FileText,
  Image as ImageIcon,
  Loader2,
  Play,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import type { OrganizationContext, ScreenshotPayload } from '../types/triage';
import { defangNarrativeText } from '../utils/defang';
import { parseEmlFileContent } from '../utils/emlParser';
import type { LocalPreExtractionSummary } from '../utils/localForensics';

interface EvidenceIngestionPanelProps {
  headers: string;
  body: string;
  fileName: string;
  screenshot: ScreenshotPayload | null;
  orgContext: OrganizationContext;
  localPreExtraction: LocalPreExtractionSummary | null;
  isAnalyzing: boolean;
  progressStepIndex: number;
  dailyQuotaExhausted: boolean;
  cooldownRemaining: number;
  dedupNotice: string | null;
  onHeadersChange: (value: string) => void;
  onBodyChange: (value: string) => void;
  onFileNameChange: (value: string) => void;
  onScreenshotChange: (value: ScreenshotPayload | null) => void;
  onClearAll: () => void;
  onRunTriage: () => void;
  onOpenOrgDrawer: () => void;
}

type InputTab = 'headers' | 'body' | 'safe-preview';

export const TRIAGE_PROGRESS_STEPS = [
  'Parsing Headers',
  'Defanging IoCs',
  'Verifying Domains',
  'Generating Hunt Queries',
] as const;

const ALLOWED_IMAGE_TYPES: Array<ScreenshotPayload['mimeType']> = [
  'image/png',
  'image/jpeg',
  'image/webp',
];
const MAX_IMAGE_BYTES = 2.75 * 1024 * 1024;
const MAX_EML_BYTES = 3.5 * 1024 * 1024;

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function EvidenceIngestionPanel({
  headers,
  body,
  fileName,
  screenshot,
  orgContext,
  localPreExtraction,
  isAnalyzing,
  progressStepIndex,
  dailyQuotaExhausted,
  cooldownRemaining,
  dedupNotice,
  onHeadersChange,
  onBodyChange,
  onFileNameChange,
  onScreenshotChange,
  onClearAll,
  onRunTriage,
  onOpenOrgDrawer,
}: EvidenceIngestionPanelProps) {
  const [activeTab, setActiveTab] = useState<InputTab>('headers');
  const [emlDragActive, setEmlDragActive] = useState(false);
  const [imgDragActive, setImgDragActive] = useState(false);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);

  const emlInputRef = useRef<HTMLInputElement>(null);
  const imgInputRef = useRef<HTMLInputElement>(null);

  const processEmlFile = useCallback(
    (file: File) => {
      setUploadError(null);
      if (file.size > MAX_EML_BYTES) {
        setUploadError('Email file exceeds 3.5 MB maximum upload size.');
        return;
      }

      const reader = new FileReader();
      reader.onload = () => {
        const text = typeof reader.result === 'string' ? reader.result : '';
        const parsed = parseEmlFileContent(text);
        onHeadersChange(parsed.headers);
        onBodyChange(parsed.body);
        onFileNameChange(file.name);
        setUploadNotice(
          `Parsed ${file.name}: separated SMTP headers and email body safely.`
        );
      };
      reader.onerror = () => {
        setUploadError('Could not read the uploaded .eml file.');
      };
      reader.readAsText(file);
    },
    [onBodyChange, onFileNameChange, onHeadersChange]
  );

  const processImageFile = useCallback(
    (file: File) => {
      setUploadError(null);
      if (!ALLOWED_IMAGE_TYPES.includes(file.type as ScreenshotPayload['mimeType'])) {
        setUploadError(
          'Unsupported image type. Please upload or paste a PNG, JPG, or WebP screenshot.'
        );
        return;
      }
      if (file.size > MAX_IMAGE_BYTES) {
        setUploadError('Screenshot exceeds 2.75 MB size limit (4 MB API payload cap).');
        return;
      }

      const reader = new FileReader();
      reader.onload = () => {
        const dataUrl = typeof reader.result === 'string' ? reader.result : '';
        const commaIdx = dataUrl.indexOf(',');
        if (commaIdx === -1) {
          setUploadError('Failed to encode screenshot image.');
          return;
        }
        const base64 = dataUrl.slice(commaIdx + 1);
        onScreenshotChange({
          mimeType: file.type as ScreenshotPayload['mimeType'],
          base64,
          fileName: file.name || `clipboard-capture.${file.type.split('/')[1]}`,
          sizeBytes: file.size,
        });
        setUploadNotice(`Attached screenshot (${formatBytes(file.size)}) for visual & QR inspection.`);
      };
      reader.onerror = () => {
        setUploadError('Could not read the screenshot image.');
      };
      reader.readAsDataURL(file);
    },
    [onScreenshotChange]
  );

  // Global clipboard paste support (Ctrl+V / Cmd+V) for screenshots
  useEffect(() => {
    const handlePaste = (event: ClipboardEvent) => {
      const items = event.clipboardData?.items;
      if (!items) return;

      for (let i = 0; i < items.length; i += 1) {
        const item = items[i];
        if (item.kind === 'file' && item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            event.preventDefault();
            processImageFile(file);
            break;
          }
        }
      }
    };

    window.addEventListener('paste', handlePaste);
    return () => window.removeEventListener('paste', handlePaste);
  }, [processImageFile]);

  const handleEmlDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setEmlDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) processEmlFile(file);
  };

  const handleEmlInputChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) processEmlFile(file);
    e.target.value = '';
  };

  const handleImgDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setImgDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) processImageFile(file);
  };

  const handleImgInputChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) processImageFile(file);
    e.target.value = '';
  };

  const hasAnyEvidence = Boolean(headers.trim() || body.trim() || screenshot);
  const headerLineCount = headers.trim() ? headers.trim().split('\n').length : 0;

  return (
    <div className="flex flex-col gap-5">
      {/* Main Ingestion Surface */}
      <div className="rounded-xl border border-[#1F2937] bg-[#111827] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-[#1F2937]">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Evidence Ingestion
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Drop a raw <code className="text-cyan-400">.eml</code> file, paste headers/HTML, or paste a login screenshot.
            </p>
          </div>
          {hasAnyEvidence && (
            <button
              type="button"
              onClick={() => {
                setUploadNotice(null);
                setUploadError(null);
                onClearAll();
              }}
              className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 text-xs font-medium text-slate-400 transition-colors hover:border-red-500/40 hover:text-red-300 cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Clear</span>
            </button>
          )}
        </div>

        {/* Active Org Context Summary Bar */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-slate-300">
            <span className="font-medium text-slate-400">Context:</span>
            <span className="font-mono text-cyan-300">{orgContext.companyDomain}</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span>{orgContext.targetDepartment}</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {orgContext.vipExecutives.length} VIPs
            </span>
          </div>
          <button
            type="button"
            onClick={onOpenOrgDrawer}
            className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            Edit Context
          </button>
        </div>

        {/* .eml Drag-and-Drop Zone */}
        <div className="mt-4">
          <input
            ref={emlInputRef}
            type="file"
            accept=".eml,.msg,.txt,message/rfc822"
            onChange={handleEmlInputChange}
            className="hidden"
          />
          <div
            role="button"
            tabIndex={0}
            onClick={() => emlInputRef.current?.click()}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                emlInputRef.current?.click();
              }
            }}
            onDragOver={(e) => {
              e.preventDefault();
              setEmlDragActive(true);
            }}
            onDragLeave={() => setEmlDragActive(false)}
            onDrop={handleEmlDrop}
            className={`flex items-center justify-between gap-3 rounded-lg border border-dashed px-4 py-3.5 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] ${
              emlDragActive
                ? 'border-[#06B6D4] bg-cyan-500/10'
                : 'border-[#374151] bg-[#0B0F19]/80 hover:border-cyan-500/50 hover:bg-[#0B0F19]'
            }`}
          >
            <div className="flex min-w-0 items-center gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#111827] border border-[#1F2937] text-cyan-400">
                <UploadCloud className="h-4 w-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <p className="truncate text-xs font-semibold text-slate-200">
                  {fileName ? `Loaded: ${fileName}` : 'Drop raw .eml file or click to browse'}
                </p>
                <p className="text-[11px] text-slate-400">
                  Client-side RFC 5322 MIME parser splits headers &amp; body locally
                </p>
              </div>
            </div>
            <span className="rounded-full border border-[#1F2937] bg-[#111827] px-3 py-1 text-[11px] font-semibold text-slate-300 whitespace-nowrap shrink-0">
              Browse .eml
            </span>
          </div>
        </div>

        {/* Raw Email Input Tabs */}
        <div className="mt-5">
          <div
            role="tablist"
            aria-label="Email evidence input views"
            className="flex flex-wrap items-center gap-1 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'headers'}
              onClick={() => setActiveTab('headers')}
              className={`inline-flex flex-1 items-center justify-center gap-1.5 rounded-md px-2.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'headers'
                  ? 'bg-[#111827] text-cyan-300 border border-[#1F2937]'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <FileCode className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Paste SMTP Headers</span>
              {headerLineCount > 0 && (
                <span className="font-mono text-[11px] tabular-nums text-slate-500">
                  ({headerLineCount})
                </span>
              )}
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'body'}
              onClick={() => setActiveTab('body')}
              className={`inline-flex flex-1 items-center justify-center gap-1.5 rounded-md px-2.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'body'
                  ? 'bg-[#111827] text-cyan-300 border border-[#1F2937]'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Paste Email Body / HTML</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'safe-preview'}
              onClick={() => setActiveTab('safe-preview')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-md px-2.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'safe-preview'
                  ? 'bg-[#111827] text-emerald-300 border border-[#1F2937]'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Safe Source</span>
            </button>
          </div>

          <div className="mt-3">
            {activeTab === 'headers' && (
              <div>
                <textarea
                  value={headers}
                  onChange={(e) => onHeadersChange(e.target.value)}
                  rows={10}
                  spellCheck={false}
                  placeholder={`Paste raw SMTP headers here...\nAuthentication-Results: mx.company.com; spf=fail; dkim=none; dmarc=fail\nFrom: "IT Support" <security@company.com>\nReply-To: support@lookalike-verify.support`}
                  aria-label="Paste SMTP Headers"
                  className="w-full resize-y rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3.5 font-mono text-xs leading-relaxed text-slate-200 placeholder:text-slate-600 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                />
              </div>
            )}

            {activeTab === 'body' && (
              <div>
                <textarea
                  value={body}
                  onChange={(e) => onBodyChange(e.target.value)}
                  rows={10}
                  spellCheck={false}
                  placeholder="Paste raw plain-text or HTML email body here. HTML is never executed or rendered in the DOM."
                  aria-label="Paste Email Body or HTML"
                  className="w-full resize-y rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3.5 font-mono text-xs leading-relaxed text-slate-200 placeholder:text-slate-600 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                />
              </div>
            )}

            {activeTab === 'safe-preview' && (
              <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19]">
                <div className="flex items-center justify-between border-b border-[#1F2937] px-3.5 py-2 text-[11px] text-emerald-400">
                  <span className="inline-flex items-center gap-1.5 font-medium">
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    Sandboxed escaped source preview (HTML &amp; scripts never rendered)
                  </span>
                </div>
                <pre className="max-h-64 overflow-auto p-3.5 font-mono text-xs leading-relaxed text-slate-300 whitespace-pre-wrap break-all">
                  {headers || body
                    ? `=== RAW SMTP HEADERS ===\n${headers || '(None)'}\n\n=== RAW EMAIL BODY / HTML ===\n${body || '(None)'}`
                    : 'No email content loaded yet. Upload an .eml file or load a sample phish to inspect escaped raw source.'}
                </pre>
              </div>
            )}
          </div>
        </div>

        {/* Multimodal Screenshot Uploader */}
        <div className="mt-5 border-t border-[#1F2937] pt-5">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200">
              Multimodal Screenshot Evidence (Optional)
            </span>
            <span className="text-[11px] text-slate-400">
              Supports <kbd className="rounded border border-[#1F2937] bg-[#0B0F19] px-1.5 py-0.5 font-mono text-[10px] text-slate-300">Ctrl+V</kbd> paste
            </span>
          </div>

          <input
            ref={imgInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            onChange={handleImgInputChange}
            className="hidden"
          />

          {screenshot ? (
            <div className="flex items-center gap-3.5 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3">
              <img
                src={`data:${screenshot.mimeType};base64,${screenshot.base64}`}
                alt="Attached suspicious email or login page screenshot"
                referrerPolicy="no-referrer"
                className="h-16 w-24 shrink-0 rounded-md border border-[#1F2937] bg-[#111827] object-cover"
              />
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-semibold text-slate-100">
                  {screenshot.fileName}
                </p>
                <p className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-400">
                  {screenshot.mimeType} · {formatBytes(screenshot.sizeBytes)}
                </p>
                <p className="mt-1 text-[11px] text-cyan-400">
                  Ready for brand-spoofing, fake portal &amp; QR (quishing) inspection
                </p>
              </div>
              <button
                type="button"
                onClick={() => onScreenshotChange(null)}
                aria-label="Remove screenshot"
                className="rounded-full border border-[#1F2937] bg-[#111827] p-1.5 text-slate-400 hover:border-red-500/40 hover:text-red-300 transition-colors cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          ) : (
            <div
              role="button"
              tabIndex={0}
              onClick={() => imgInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  imgInputRef.current?.click();
                }
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setImgDragActive(true);
              }}
              onDragLeave={() => setImgDragActive(false)}
              onDrop={handleImgDrop}
              className={`flex items-center gap-3 rounded-lg border border-dashed px-4 py-3 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] ${
                imgDragActive
                  ? 'border-[#06B6D4] bg-cyan-500/10'
                  : 'border-[#374151] bg-[#0B0F19]/80 hover:border-cyan-500/50 hover:bg-[#0B0F19]'
              }`}
            >
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#1F2937] bg-[#111827] text-slate-300">
                <ImageIcon className="h-4 w-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <p className="text-xs font-medium text-slate-200">
                  Drop PNG/JPG screenshot of rendered email, login portal, or QR code
                </p>
                <p className="text-[11px] text-slate-500">
                  Or click to select · Clipboard Ctrl+V enabled anywhere on page
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Instant Local Pre-Extraction Summary (Zero Gemini API calls) */}
        {localPreExtraction && (
          <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3.5 py-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-slate-200">
                Local Pre-Extraction (0 API calls)
              </span>
              <span className="font-mono text-[11px] tabular-nums text-slate-400">
                SPF:{localPreExtraction.spf} · DKIM:{localPreExtraction.dkim} · DMARC:{localPreExtraction.dmarc}
              </span>
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11px] tabular-nums text-slate-400">
              <span>{localPreExtraction.rawUrls.length} URLs</span>
              <span aria-hidden="true">·</span>
              <span>{localPreExtraction.rawDomains.length} Domains</span>
              <span aria-hidden="true">·</span>
              <span>{localPreExtraction.rawIps.length} IPs</span>
              {localPreExtraction.thirdPartyEspDetected && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-sans text-cyan-400">
                    ESP: {defangNarrativeText(localPreExtraction.thirdPartyEspDetected)}
                  </span>
                </>
              )}
            </div>
            {localPreExtraction.ruleHits.length > 0 && (
              <p className="mt-1.5 text-[11px] leading-relaxed text-amber-300">
                Local rule signals:{' '}
                {localPreExtraction.ruleHits
                  .slice(0, 2)
                  .map((hit) => defangNarrativeText(hit))
                  .join(' · ')}
              </p>
            )}
          </div>
        )}

        {/* Inline Upload, Dedup & Quota Feedback */}
        {uploadError && (
          <div
            role="alert"
            className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2 text-xs text-red-300"
          >
            {uploadError}
          </div>
        )}
        {uploadNotice && !uploadError && (
          <div className="mt-3 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-2 text-xs text-cyan-200">
            {uploadNotice}
          </div>
        )}

        {/* Primary Action Button + Multi-Step Progress */}
        <div className="mt-6">
          <button
            type="button"
            onClick={onRunTriage}
            disabled={isAnalyzing || !hasAnyEvidence}
            className="flex h-11 w-full items-center justify-center gap-2 rounded-full bg-[#06B6D4] px-6 text-sm font-bold text-[#0B0F19] transition-all duration-150 hover:bg-cyan-400 active:scale-[0.99] disabled:cursor-not-allowed disabled:bg-[#1F2937] disabled:text-slate-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 focus-visible:ring-offset-2 focus-visible:ring-offset-[#111827] cursor-pointer"
          >
            {isAnalyzing ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>Running Tier-2 Triage Analysis...</span>
              </>
            ) : dailyQuotaExhausted ? (
              <>
                <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                <span>Run Local Rule-Based Triage (Daily AI Quota Exhausted)</span>
              </>
            ) : cooldownRemaining > 0 ? (
              <>
                <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                <span>Run Local Triage (AI Cooldown: {cooldownRemaining}s)</span>
              </>
            ) : (
              <>
                <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                <span>Run Tier-2 Triage Analysis</span>
              </>
            )}
          </button>

          {isAnalyzing && (
            <div
              aria-live="polite"
              className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3.5"
            >
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {TRIAGE_PROGRESS_STEPS.map((step, idx) => {
                  const isDone = idx < progressStepIndex;
                  const isCurrent = idx === progressStepIndex;
                  return (
                    <div
                      key={step}
                      className={`flex items-center gap-2 text-xs transition-colors ${
                        isDone
                          ? 'text-emerald-400'
                          : isCurrent
                            ? 'text-cyan-300 font-semibold'
                            : 'text-slate-500'
                      }`}
                    >
                      {isDone ? (
                        <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      ) : isCurrent ? (
                        <Loader2
                          className="h-3.5 w-3.5 shrink-0 animate-spin"
                          aria-hidden="true"
                        />
                      ) : (
                        <span
                          className="inline-block h-3.5 w-3.5 shrink-0 text-center font-mono text-[10px] leading-[14px]"
                          aria-hidden="true"
                        >
                          {idx + 1}
                        </span>
                      )}
                      <span className="truncate">{step}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Security Guardrails Info Strip (Quiet, functional reference) */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-[11px] text-slate-500">
        <span>XML containment active (&lt;untrusted_email_evidence&gt;)</span>
        <span aria-hidden="true">·</span>
        <span>Zero-click IoC defanging enforced</span>
        <span aria-hidden="true">·</span>
        <span>Live Google Search domain grounding</span>
      </div>
    </div>
  );
}
