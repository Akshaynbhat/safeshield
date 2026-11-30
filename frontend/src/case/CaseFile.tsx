import { Download, FileText, Printer } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { downloadFile, utc } from '../lib/format';
import { freshResult } from '../lib/session';
import type { AnalysisResponse, Explanation } from '../types';
import { Loading, Problem, Tape, Unknown } from '../ui/ui';
import ReportTab from './ReportTab';
import FindingsTab from './FindingsTab';
import ListenButton from './ListenButton';
import ScamStory from './ScamStory';
import TextLinkTab from './TextLinkTab';
import { AssessmentPanel, ContextualReading, FeedbackPanel, VerifiedCorrection } from './ResultPanels';
import { classOf, DecisionSteps, Disclosure, ResultSheet, WarningSigns } from './ResultSheet';

export interface CaseDetails {
  explanation?: Explanation;
}

/**
 * A result reads top to bottom: the stamped verdict with its score and reasons, the warning signs the brief asks
 * for, then labelled rows that open for more. A section named in the address (#/case/<id>/<section>) opens itself.
 */
export default function CaseFile({ caseId, tab, signedIn = false }: { caseId: string; tab: string; signedIn?: boolean }) {
  const [report, setReport] = useState<AnalysisResponse | null>(() => freshResult(caseId) || null);
  const [details, setDetails] = useState<CaseDetails>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [partial, setPartial] = useState('');
  const [printing, setPrinting] = useState(false);

  useEffect(() => {
    let live = true;
    const known = freshResult(caseId);
    setReport(known || null);
    setDetails({});
    setError('');
    setPartial('');
    setLoading(true);
    (async () => {
      try {
        const base = known || await api.getCase(caseId);
        if (!live) return;
        setReport(base);
        try {
          const explanation = await api.getExplanation(caseId);
          if (live) setDetails({ explanation });
        } catch {
          if (live) setPartial("Some details didn't load. Reload the page to try again.");
        }
      } catch (problem) {
        if (live) setError((problem as Error).message);
      } finally {
        if (live) setLoading(false);
      }
    })();
    return () => { live = false; };
  }, [caseId]);

  useEffect(() => {
    if (!printing) return undefined;
    const timer = window.setTimeout(() => { window.print(); setPrinting(false); }, 150);
    return () => window.clearTimeout(timer);
  }, [printing]);

  const exportCase = useCallback(async () => {
    try {
      const value = await api.getExport(caseId);
      downloadFile(`safeshield-${caseId}.json`, JSON.stringify(value, null, 2), 'application/json');
    } catch (problem) { setPartial((problem as Error).message); }
  }, [caseId]);

  if (error) {
    return (
      <div className="page">
        <Unknown title="This result couldn't be opened">
          <p>{error}</p>
          <p><a href="#/results">Go to my results</a></p>
        </Unknown>
      </div>
    );
  }
  if (!report) return <div className="page"><Loading>Opening the result</Loading></div>;

  const opens = (name: string) => printing || tab === name;
  return (
    <div className={`result result-${classOf(report)}`}>
      <div className="result-band" aria-hidden="true" />
      {report.is_replay && <Tape>{report.replay_label || 'Replay data, not a live result'}</Tape>}
      <ResultSheet report={report} />
      <VerifiedCorrection report={report} />
      <WarningSigns report={report} />
      <ScamStory report={report} />
      <p className="result-caveat">This is an automated signal, not proof. Checked {utc(report.created_at)}.</p>

      {partial && <Problem>{partial}</Problem>}
      <div className="more-list">
        <Disclosure title="How we reached this score" hint="Each step of the decision, and what it can't tell you" open={opens('steps')}>
          <DecisionSteps report={report} />
        </Disclosure>
        <Disclosure title="What the AI read in it" hint="The contextual AI's reading, with the verified examples it used" open={opens('ai')}>
          <ContextualReading report={report} />
        </Disclosure>
        <Disclosure title="What each check found" hint="Message model, rules and link checks, with their evidence" open={opens('findings')}>
          <FindingsTab report={report} explanation={details.explanation} loading={loading} />
        </Disclosure>
        <Disclosure title="Message and link in detail" hint="The submitted text and the full link inspection" open={opens('text')}>
          <TextLinkTab report={report} />
        </Disclosure>
        <Disclosure title="Technical summary" hint="Every component's own output, for experts" open={opens('technical')}>
          <AssessmentPanel report={report} />
        </Disclosure>
        <Disclosure title="Full report" hint="Everything recorded about this check" open={opens('report')}>
          <ReportTab caseId={caseId} />
        </Disclosure>
      </div>

      <div className="result-actions no-print">
        <a className="button" href={api.reportPdfUrl(caseId)} download><FileText size={17} aria-hidden="true" />Download PDF</a>
        <ListenButton report={report} />
        <button type="button" className="button" onClick={() => setPrinting(true)}><Printer size={17} aria-hidden="true" />Print</button>
        <button type="button" className="button button-quiet" onClick={exportCase}><Download size={17} aria-hidden="true" />Export data</button>
      </div>

      <FeedbackPanel report={report} signedIn={signedIn} />
    </div>
  );
}
