import { useEffect, useState } from 'react';
import { Check, CheckSquare, Copy, Lock, ShieldCheck, Square, Wrench } from 'lucide-react';
import type { RemediationPhase, RemediationStep } from '../types/triage';
import { defangNarrativeText } from '../utils/defang';

interface RemediationPlaybookCardProps {
  reportId: string;
  steps: RemediationStep[];
  canViewCommands: boolean;
}

const PHASE_STYLE: Record<
  RemediationPhase,
  { label: string; textClass: string }
> = {
  CONTAIN: { label: 'Contain', textClass: 'text-red-400' },
  ERADICATE: { label: 'Eradicate', textClass: 'text-amber-400' },
  RECOVER: { label: 'Recover', textClass: 'text-cyan-400' },
  HARDEN: { label: 'Harden', textClass: 'text-emerald-400' },
};

export function RemediationPlaybookCard({
  reportId,
  steps,
  canViewCommands,
}: RemediationPlaybookCardProps) {
  const [completedIndices, setCompletedIndices] = useState<number[]>([]);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setCompletedIndices([]);
  }, [reportId]);

  if (!steps || steps.length === 0) return null;

  const toggleStep = (idx: number) => {
    setCompletedIndices((prev) =>
      prev.includes(idx) ? prev.filter((i) => i !== idx) : [...prev, idx]
    );
  };

  const copyText = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch {
      // Clipboard API unavailable
    }
  };

  const fullPlaybookText = steps
    .map((step, idx) => {
      const lines = [
        `${idx + 1}. [${step.phase}] ${defangNarrativeText(step.title)} (Owner: ${step.owner})`,
        `   ${defangNarrativeText(step.action)}`,
      ];
      if (canViewCommands && step.commandOrRule) {
        lines.push(`   Command / Rule:\n${step.commandOrRule}`);
      }
      return lines.join('\n');
    })
    .join('\n\n');

  const completedCount = completedIndices.length;

  return (
    <section
      aria-label="Remediation and Containment Playbook"
      className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Wrench className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Remediation &amp; Eradication Playbook
            </h3>
            <p className="text-xs text-slate-400">
              Step-by-step containment, removal, and hardening actions tailored to this specific attempt.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1.5 font-mono text-xs tabular-nums text-slate-400">
            <ShieldCheck
              className={`h-3.5 w-3.5 ${
                completedCount === steps.length ? 'text-emerald-400' : 'text-slate-500'
              }`}
              aria-hidden="true"
            />
            <span>
              {completedCount}/{steps.length} done
            </span>
          </span>

          <button
            type="button"
            onClick={() => copyText(fullPlaybookText, 'playbook-all')}
            className="inline-flex h-8 items-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/10 px-3.5 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copiedKey === 'playbook-all' ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                <span className="text-emerald-300">Copied Playbook</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Copy Playbook</span>
              </>
            )}
          </button>
        </div>
      </div>

      <ol className="mt-4 divide-y divide-[#1F2937] border-t border-[#1F2937]">
        {steps.map((step, idx) => {
          const isDone = completedIndices.includes(idx);
          const phaseMeta = PHASE_STYLE[step.phase] ?? PHASE_STYLE.CONTAIN;
          const cmdKey = `cmd-${idx}`;

          return (
            <li key={`${step.phase}-${idx}`} className="py-4 first:pt-4 last:pb-0">
              <div className="flex items-start gap-3">
                <button
                  type="button"
                  onClick={() => toggleStep(idx)}
                  aria-pressed={isDone}
                  aria-label={`Mark step ${idx + 1} (${step.title}) as ${isDone ? 'incomplete' : 'complete'}`}
                  className="mt-0.5 shrink-0 text-slate-400 transition-colors hover:text-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] rounded cursor-pointer"
                >
                  {isDone ? (
                    <CheckSquare className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                  ) : (
                    <Square className="h-4 w-4" aria-hidden="true" />
                  )}
                </button>

                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                    <span className="font-mono font-semibold tabular-nums text-slate-500">
                      0{idx + 1}.
                    </span>
                    <span className={`font-mono font-semibold uppercase ${phaseMeta.textClass}`}>
                      {phaseMeta.label}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span className="text-slate-400">{step.owner}</span>
                  </div>

                  <h4
                    className={`mt-1 text-sm font-semibold transition-colors ${
                      isDone ? 'text-slate-500 line-through' : 'text-slate-100'
                    }`}
                  >
                    {defangNarrativeText(step.title)}
                  </h4>

                  <p
                    className={`mt-1 text-xs leading-relaxed break-words ${
                      isDone ? 'text-slate-500' : 'text-slate-300'
                    }`}
                  >
                    {defangNarrativeText(step.action)}
                  </p>

                  {canViewCommands && step.commandOrRule && (
                    <div className="mt-3 rounded-lg border border-[#1F2937] bg-[#0B0F19]">
                      <div className="flex items-center justify-between border-b border-[#1F2937] px-3 py-1.5 text-[11px] text-slate-400">
                        <span className="font-mono text-slate-400">
                          Ready-to-run containment command
                        </span>
                        <button
                          type="button"
                          onClick={() => copyText(step.commandOrRule!, cmdKey)}
                          className="inline-flex items-center gap-1 font-semibold text-cyan-400 hover:text-cyan-300 transition-colors cursor-pointer"
                        >
                          {copiedKey === cmdKey ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                              <span className="text-emerald-300">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" aria-hidden="true" />
                              <span>Copy</span>
                            </>
                          )}
                        </button>
                      </div>
                      <pre className="overflow-x-auto p-3 font-mono text-[11px] leading-relaxed text-cyan-100 select-all">
                        <code>{step.commandOrRule}</code>
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            </li>
          );
        })}
      </ol>

      {!canViewCommands && (
        <div className="mt-4 flex items-center gap-2 rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 text-xs text-slate-400">
          <Lock className="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
          <span>
            Executable containment scripts and gateway rules are withheld for Tier-1 Analyst accounts (Tier-2 Responder clearance required).
          </span>
        </div>
      )}
    </section>
  );
}
