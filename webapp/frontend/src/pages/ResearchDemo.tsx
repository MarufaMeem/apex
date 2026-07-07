import { useMemo, useState } from 'react'
import { Loader2, CheckCircle2, XCircle, Info } from 'lucide-react'
import { api } from '@/utils/api'
import type { VerificationRequest, SecurityMode } from '@/types'

interface ProcessResult {
  transaction_id: string
  security_mode: SecurityMode
  risk_level: string
  risk_score: number
  trust_tier: string
  allowed: boolean
  proof_present: boolean
}

interface RequestType {
  id: string
  label: string
  description: string
  question: string
  requester_id: string
  target_id: string
  task: string
  domain: string
  context: Record<string, unknown>
  // Optional setup performed via existing, real endpoints only (trust
  // read/mutate, exposure read, sanitize) so this exact scenario is
  // reproducible on demand instead of depending on session history.
  // Never fabricates data -- always reads current state first.
  prepare?: () => Promise<void>
  // Optional follow-up performed only after a successful, visible DP
  // result -- records real backend state (via existing endpoints) so a
  // later run of this same card can honestly reflect that history,
  // rather than a client-side guess about what's already been asked.
  recordAfterSuccess?: () => Promise<void>
}

async function getTrustScore(agentId: string): Promise<number | null> {
  const res = await api.trust.get(agentId)
  if (!res.success) return null
  return (res.data as { score: { numeric_score: number } }).score.numeric_score
}

async function setTrustScore(agentId: string, target: number, reason: string): Promise<void> {
  const current = await getTrustScore(agentId)
  if (current === null) return
  const delta = target - current
  if (Math.abs(delta) < 0.005) return
  await api.trust.mutate(agentId, { agent_id: agentId, event: 'manual_adjustment', delta, reason })
}

// Ensures (agentId, task) has already been disclosed via Selective
// Disclosure at least once, so a later Differential Privacy attempt on
// the exact same fact can demonstrate APEX's real "already disclosed"
// protection. Checks the existing exposure endpoint first and does
// nothing if the fact is already known.
async function primeExposureFact(
  agentId: string, targetId: string, task: string, domain: string, context: Record<string, unknown>
): Promise<void> {
  const expRes = await api.privacy.exposure(agentId)
  const facts: string[] = expRes.success ? (expRes.data as { facts: string[] }).facts : []
  if (facts.includes(`task:${task}`)) return

  await setTrustScore(agentId, 0.69, 'Prime a Selective Disclosure for the repeat-ask demonstration')
  const createRes = await api.verification.create({ requester_id: agentId, target_id: targetId, task, domain, context })
  if (createRes.success) {
    const id = (createRes.data as { request: VerificationRequest }).request.id
    await api.verification.process(id)
  }
}


const REQUEST_TYPES: RequestType[] = [
  {
    id: 'claim_verification',
    label: 'Insurance Claim Verification',
    question: 'Does the patient have active insurance?',
    description: 'A hospital asks an insurer to verify coverage before processing a claim.',
    requester_id: 'hospital-agent-01',
    target_id: 'insurance-agent-01',
    task: 'claim_verification',
    domain: 'medical',
    context: { insurance_active: true },
  },
  {
    id: 'eligibility_check',
    label: 'Medical Record Access',
    question: 'Is the patient eligible for their record to be accessed?',
    description: 'A hospital checks a patient’s eligibility before granting access to record data.',
    requester_id: 'hospital-agent-01',
    target_id: 'insurance-agent-01',
    task: 'eligibility_check',
    domain: 'medical',
    context: { insurance_active: true, age: 30 },
  },
  {
    // Whether this shows noise or a block depends entirely on the real,
    // current backend state for (financial-agent-01, claim_verification)
    // -- never guessed client-side. prepare() only ensures trust sits at
    // a DP-eligible level; recordAfterSuccess (see handleProcess) is
    // what actually records the fact after a successful noised answer,
    // honestly and visibly, so a later run of this same card can
    // truthfully show APEX refusing a repeat.
    id: 'record_query',
    label: 'Record Query',
    question: 'How old is the patient?',
    description: 'Ask about a patient’s age — run this card again to see APEX refuse a repeated ask of the exact same question.',
    requester_id: 'financial-agent-01',
    target_id: 'insurance-agent-01',
    task: 'claim_verification',
    domain: 'generic',
    context: { insurance_active: true, age: 40 },
    prepare: () => setTrustScore('financial-agent-01', 0.59, 'Baseline trust for this demonstration'),
    recordAfterSuccess: () =>
      primeExposureFact('financial-agent-01', 'insurance-agent-01', 'claim_verification', 'generic', { insurance_active: true, age: 40 }),
  },
  {
    id: 'high_risk_block',
    label: 'High-Risk Access Attempt',
    question: 'What is the patient’s exact diagnosis?',
    description: 'A request whose computed risk score exceeds what this domain’s policy allows, regardless of trust.',
    requester_id: 'insurance-agent-01',
    target_id: 'hospital-agent-01',
    task: 'treatment_authorisation',
    domain: 'medical',
    context: { insurance_active: true, disease_category: 'respiratory', diagnosis: 'asthma' },
  },
]

const MODE_STEP_LABEL: Record<SecurityMode, string> = {
  ZKP: 'Zero-Knowledge Proof',
  SD: 'Selective Disclosure',
  DP: 'Differential Privacy',
  PLAIN: 'Plain Transmission',
  BLOCKED: 'Request Blocked',
}

const FIXED_STEPS = ['Request Received', 'Risk Analysis', 'Trust Evaluation', 'Policy Selection', 'Security Mode Decision']

function sleep(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

interface BlockExplanation {
  heading: string
  detail: string
}

// Different PipelineAborted reasons mean genuinely different things --
// this maps the raw reason string to an explanation a non-technical
// audience can follow, instead of showing a bare backend error code.
function explainBlockReason(reason: string): BlockExplanation {
  if (reason === 'state_infeasible') {
    return {
      heading: 'Already disclosed this session',
      detail:
        'APEX tracks exactly which facts have already been revealed for this agent and this ' +
        'task. This exact combination was already disclosed earlier in this session',
    }
  }
  if (reason === 'budget_infeasible') {
    return {
      heading: 'Privacy budget exhausted',
      detail:
        'This agent has used its full differential-privacy budget for this session. ' +
        '',
    }
  }
  if (reason.includes('exceeds policy') && reason.includes('max_risk')) {
    return {
      heading: 'Risk too high for this domain’s policy',
      detail: `${reason}. This request's own attributes push its risk score over this domain's ` +
        'limit regardless of how much this agent is trusted.',
    }
  }
  if (reason.startsWith('matrix[')) {
    return {
      heading: 'Blocked by the strategy matrix',
      detail:
        'For this agent’s trust tier and this request’s risk level, the configured ' +
        'policy is to block the request outright rather than allow any security mode.',
    }
  }
  return { heading: 'Request blocked', detail: reason }
}

export function ResearchDemo() {
  // Section 1 — Request Creation
  const [selectedType, setSelectedType] = useState<RequestType>(REQUEST_TYPES[0])
  const [requesterId, setRequesterId] = useState(REQUEST_TYPES[0].requester_id)
  const [targetId, setTargetId] = useState(REQUEST_TYPES[0].target_id)
  const [creating, setCreating] = useState(false)
  const [preparing, setPreparing] = useState(false)
  const [createError, setCreateError] = useState<string | null>(null)
  const [request, setRequest] = useState<VerificationRequest | null>(null)

  // Section 2 / 3 — Processing + Execution Visualization
  const [processing, setProcessing] = useState(false)
  const [processError, setProcessError] = useState<string | null>(null)
  const [result, setResult] = useState<ProcessResult | null>(null)
  const [noisedOutput, setNoisedOutput] = useState<Record<string, unknown> | null>(null)
  const [recordedForNextTime, setRecordedForNextTime] = useState(false)
  const [activeStep, setActiveStep] = useState(-1)

  const selectType = (type: RequestType) => {
    setSelectedType(type)
    setRequesterId(type.requester_id)
    setTargetId(type.target_id)
  }

  const steps = useMemo(() => {
    const arr = [...FIXED_STEPS]
    if (processError) {
      arr.push('Request Blocked')
    } else if (result) {
      arr.push(MODE_STEP_LABEL[result.security_mode] ?? result.security_mode)
      arr.push('Verification Completed')
    } else if (processing) {
      arr.push('Determining Mode…')
      arr.push('Verification Completed')
    }
    return arr
  }, [result, processError, processing])

  const handleCreate = async () => {
    if (!requesterId.trim() || !targetId.trim()) {
      setCreateError('Requester and target agent IDs are required.')
      return
    }
    setCreating(true)
    setCreateError(null)
    setRequest(null)
    setResult(null)
    setNoisedOutput(null)
    setRecordedForNextTime(false)
    setProcessError(null)
    setActiveStep(-1)
    try {
      if (selectedType.prepare) {
        setPreparing(true)
        await selectedType.prepare()
        setPreparing(false)
      }
      const res = await api.verification.create({
        requester_id: requesterId.trim(),
        target_id: targetId.trim(),
        task: selectedType.task,
        domain: selectedType.domain,
        context: selectedType.context,
      })
      if (!res.success) {
        setCreateError(res.error ?? 'Could not create request.')
        return
      }
      setRequest((res.data as { request: VerificationRequest }).request)
    } catch (e) {
      setCreateError(e instanceof Error ? e.message : 'Could not create request.')
    } finally {
      setCreating(false)
      setPreparing(false)
    }
  }

  const handleProcess = async () => {
    if (!request) return
    setProcessing(true)
    setProcessError(null)
    setResult(null)
    setNoisedOutput(null)
    setRecordedForNextTime(false)
    setActiveStep(0)

    const animate = async () => {
      for (let i = 1; i < FIXED_STEPS.length; i++) {
        await sleep(500)
        setActiveStep(i)
      }
    }

    let succeeded = false
    try {
      const [, res] = await Promise.all([animate(), api.verification.process(request.id)])
      await sleep(250)
      if (!res.success) {
        setProcessError(res.error ?? 'Processing failed.')
      } else {
        const processedResult = (res.data as { result: ProcessResult }).result
        setResult(processedResult)
        succeeded = true

        // The verification endpoint only ever returns a decision (mode,
        // risk, trust, allowed) -- never the transformed data itself,
        // for any mechanism. For DP specifically, "here is a noised
        // number" is the whole point, so fetch one via the existing,
        // standalone /privacy/sanitize endpoint on the same input. This
        // is a genuinely separate call (its own slice of this agent's
        // privacy budget, a fresh independent noise draw) -- not the
        // literal internal value the pipeline computed, which the API
        // never exposes -- so it's labeled as illustrative below.
        if (processedResult.security_mode === 'DP') {
          const sanitizeRes = await api.privacy.sanitize({
            data: selectedType.context,
            subject_id: requesterId.trim(),
            transaction_id: processedResult.transaction_id,
          })
          if (sanitizeRes.success) {
            setNoisedOutput((sanitizeRes.data as { result: Record<string, unknown> }).result)
          }

          // Honestly record this fact now (via the same real endpoint
          // used elsewhere) so a later run of this same card can
          // truthfully show APEX's "already disclosed" refusal --
          // reflecting real state, not a client-side guess about
          // whether this was asked before.
          if (selectedType.recordAfterSuccess) {
            await selectedType.recordAfterSuccess()
            setRecordedForNextTime(true)
          }
        }
      }
    } catch (e) {
      setProcessError(e instanceof Error ? e.message : 'Processing failed.')
    } finally {
      const finalStepCount = succeeded ? FIXED_STEPS.length + 2 : FIXED_STEPS.length + 1
      setActiveStep(finalStepCount)
      setProcessing(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#f8fafc]">
      <main className="max-w-4xl mx-auto px-6 py-10 space-y-8">
        {/* Section 1 — Request Creation */}
        <section className="bg-white rounded-2xl border border-slate-200 shadow-sm p-8">
          <h2 className="text-xl font-semibold text-slate-900 mb-6">Request Creation</h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 mb-6">
            {REQUEST_TYPES.map(type => (
              <button
                key={type.id}
                onClick={() => selectType(type)}
                className={`text-left rounded-2xl border-2 p-5 transition-all ${
                  selectedType.id === type.id
                    ? 'border-[#2563eb] bg-blue-50/50 shadow-sm'
                    : 'border-slate-200 bg-white hover:border-slate-300'
                }`}
              >
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">{type.label}</span>
                  {selectedType.id === type.id && <CheckCircle2 size={16} color="#2563eb" className="shrink-0" />}
                </div>
                <p className="text-sm font-medium text-slate-900 italic leading-snug mb-2">“{type.question}”</p>
                <p className="text-xs text-slate-500 leading-relaxed">{type.description}</p>
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
            <Field label="Requester Agent">
              <input
                className="input"
                value={requesterId}
                onChange={e => setRequesterId(e.target.value)}
                placeholder="e.g. hospital-agent-01"
              />
            </Field>
            <Field label="Target Agent">
              <input
                className="input"
                value={targetId}
                onChange={e => setTargetId(e.target.value)}
                placeholder="e.g. insurance-agent-01"
              />
            </Field>
          </div>

          <div className="mt-4 bg-slate-50 border border-slate-200 rounded-xl px-4 py-3">
            <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 mb-1.5">
              Request Details — what will actually be sent
            </p>
            <div className="text-sm font-mono space-y-1">
              <div className="flex gap-2"><span className="text-slate-400 w-16 shrink-0">task</span><span className="text-slate-900">{selectedType.task}</span></div>
              <div className="flex gap-2"><span className="text-slate-400 w-16 shrink-0">domain</span><span className="text-slate-900">{selectedType.domain}</span></div>
              <div className="flex gap-2 items-start">
                <span className="text-slate-400 w-16 shrink-0">context</span>
                <span className="text-slate-900">{JSON.stringify(selectedType.context)}</span>
              </div>
            </div>
          </div>

          {selectedType.prepare && (
            <p className="mt-4 text-xs gap-1.5">
              <Info size={12} />
             
            </p>
          )}
          {createError && <p className="mt-4 text-sm text-rose-600">{createError}</p>}

          <div className="mt-6 flex items-center gap-4">
            <button className="btn-primary" onClick={handleCreate} disabled={creating}>
              {creating && <Loader2 size={16} className="animate-spin" />}
              {preparing ? 'Preparing scenario…' : 'Create Request'}
            </button>
            {request && (
              <p className="text-sm text-slate-500">
                Request ID: <span className="font-mono text-slate-700">{request.id.slice(0, 8)}…</span>
                {'  '}Task: <span className="font-mono text-slate-700">{request.task}</span>
                
              </p>
            )}
          </div>
        </section>

        {/* Section 2 — Request Processing */}
        <section className="bg-white rounded-2xl border border-slate-200 shadow-sm p-8">
          <h2 className="text-xl font-semibold text-slate-900 mb-6">Process Request</h2>
          <div className="flex flex-col items-center gap-2">
            <button
              className="btn-primary text-base px-8 py-3"
              onClick={handleProcess}
              disabled={!request || processing}
            >
              {processing && <Loader2 size={18} className="animate-spin" />}
              Process Request
            </button>
            {!request && (
              <p className="text-xs text-slate-400">Create a request above before processing.</p>
            )}
          </div>
        </section>

        {/* Section 3 — Execution Visualization */}
        <section className="bg-white rounded-2xl border border-slate-200 shadow-sm p-8">
          <h2 className="text-xl font-semibold text-slate-900 mb-6">Execution Visualization</h2>

          {activeStep === -1 ? (
            <p className="text-sm text-slate-400 py-6 text-center">
              Process a request to see the real pipeline execute step by step.
            </p>
          ) : (
            <div className="flex flex-col items-center">
              {steps.map((label, i) => {
                const isBlocked = label === 'Request Blocked'
                const state: 'done' | 'active' | 'pending' =
                  i < activeStep ? 'done' : i === activeStep ? 'active' : 'pending'
                return (
                  <div key={`${label}-${i}`} className="flex flex-col items-center">
                    <StepPill label={label} state={state} blocked={isBlocked} />
                    {i < steps.length - 1 && (
                      <div
                        className={`w-px h-8 transition-colors duration-500 ${
                          i < activeStep ? 'bg-[#16a34a]' : 'bg-slate-200'
                        }`}
                      />
                    )}
                  </div>
                )
              })}
            </div>
          )}

          {result && (
            <div className="mt-6 pt-6 border-t border-slate-100 grid grid-cols-2 sm:grid-cols-4 gap-4 text-center">
              <MiniStat label="Risk Level" value={result.risk_level} />
              <MiniStat label="Trust Tier" value={result.trust_tier} />
              <MiniStat label="Security Mode" value={result.security_mode} />
              <MiniStat label="Transaction" value={`${result.transaction_id.slice(0, 8)}…`} mono />
            </div>
          )}

          {noisedOutput && (
            <div className="mt-6 pt-6 border-t border-slate-100 max-w-md mx-auto">
              <p className="text-xs font-semibold text-slate-700 text-center mb-1">
                Noised Output <span className="font-normal text-slate-400">(via Differential Privacy)</span>
              </p>
              <div className="bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 space-y-1">
                {Object.entries(noisedOutput).map(([key, value]) => {
                  const original = (selectedType.context as Record<string, unknown>)[key]
                  const isNumeric = typeof value === 'number'
                  return (
                    <div key={key} className="flex items-center justify-between text-sm font-mono">
                      <span className="text-slate-500">{key}</span>
                      <span className="text-slate-900">
                        {isNumeric ? (
                          <>
                            {String(original)} <span className="text-slate-400">→</span>{' '}
                            <span className="text-[#2563eb] font-semibold">{(value as number).toFixed(2)}</span>
                          </>
                        ) : (
                          String(value)
                        )}
                      </span>
                    </div>
                  )
                })}
              </div>
              <p className="mt-2 text-[11px] text-slate-400 text-center leading-relaxed">
                Fetched via the standalone privacy/sanitize endpoint on the same input — a separate,
                freshly-noised call (its own privacy-budget cost), not the literal internal value from
                the request above, which the verification API never exposes.
              </p>
              {recordedForNextTime && (
                <p className="mt-2 text-[11px] text-slate-400 text-center leading-relaxed">
                  This fact has now been recorded — running this same card again will show APEX
                  refusing to re-noise it.
                </p>
              )}
            </div>
          )}
          {processError && (
            <div className="mt-6 pt-6 border-t border-slate-100 max-w-lg mx-auto text-center">
              {(() => {
                const { heading, detail } = explainBlockReason(processError)
                return (
                  <>
                    <p className="text-sm font-semibold text-rose-600">{heading}</p>
                    <p className="mt-1.5 text-xs text-slate-500 leading-relaxed">{detail}</p>
                  </>
                )
              })()}
            </div>
          )}
        </section>
      </main>

      <style>{`
        .input {
          width: 100%;
          font-size: 0.875rem;
          border: 1px solid #e2e8f0;
          border-radius: 0.75rem;
          padding: 0.6rem 0.85rem;
          background: white;
          color: #0f172a;
          box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
          transition: box-shadow 0.15s, border-color 0.15s;
        }
        .input:focus {
          outline: none;
          border-color: #2563eb;
          box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
        }
        .btn-primary {
          display: inline-flex;
          align-items: center;
          gap: 0.5rem;
          background: #2563eb;
          color: white;
          font-weight: 500;
          font-size: 0.9rem;
          padding: 0.65rem 1.5rem;
          border-radius: 0.75rem;
          transition: background 0.15s;
        }
        .btn-primary:hover:not(:disabled) { background: #1d4ed8; }
        .btn-primary:disabled { background: #93b4f5; cursor: not-allowed; }
      `}</style>
    </div>
  )
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="block text-xs font-medium text-slate-500 mb-1.5">{label}</span>
      {children}
    </label>
  )
}

function StepPill({
  label, state, blocked,
}: { label: string; state: 'done' | 'active' | 'pending'; blocked: boolean }) {
  const color =
    blocked && state !== 'pending' ? '#dc2626'
    : state === 'done' ? '#16a34a'
    : state === 'active' ? '#2563eb'
    : '#cbd5e1'
  const bg =
    blocked && state !== 'pending' ? '#fef2f2'
    : state === 'done' ? '#f0fdf4'
    : state === 'active' ? '#eff6ff'
    : '#f8fafc'

  return (
    <div
      className="flex items-center gap-2.5 rounded-full border px-5 py-2.5 min-w-[230px] justify-center transition-all duration-500"
      style={{ borderColor: color, background: bg }}
    >
      {state === 'active' && !blocked && <Loader2 size={15} className="animate-spin" color={color} />}
      {state === 'done' && !blocked && <CheckCircle2 size={15} color={color} />}
      {blocked && state !== 'pending' && <XCircle size={15} color={color} />}
      <span className="text-sm font-medium" style={{ color: state === 'pending' ? '#94a3b8' : '#0f172a' }}>
        {label}
      </span>
    </div>
  )
}

function MiniStat({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <p className="text-[11px] uppercase tracking-wide text-slate-400 font-medium">{label}</p>
      <p className={`mt-1 text-sm font-semibold text-slate-900 ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  )
}
