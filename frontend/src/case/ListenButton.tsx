import { Square, Volume2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { AnalysisResponse } from '../types';
import { plainVerdict } from './VerdictCard';

/** The result in a few spoken sentences: the verdict, up to three reasons and what to do. Nothing is said that isn't on screen. */
export function spokenSummary(report: AnalysisResponse): string {
  const plain = plainVerdict(report);
  const reasons = plain.why.slice(0, 3).map(item => item.text);
  const advice = (report.safety_recommendations || []).slice(0, 2).map(item => item.action);
  return [
    `${plain.label}.`,
    `Risk level: ${report.overall_risk}.`,
    reasons.length ? `Why: ${reasons.join(' ')}` : '',
    `What to do: ${advice.length ? advice.join(' ') : plain.action}`,
    'This is an automated signal, not proof.',
  ].filter(Boolean).join(' ');
}

function speechSupported(): boolean {
  return typeof window !== 'undefined' && 'speechSynthesis' in window && 'SpeechSynthesisUtterance' in window;
}

/** Reads the result aloud with the browser's own voice, only when pressed. Nothing is sent anywhere. */
export default function ListenButton({ report }: { report: AnalysisResponse }) {
  const [speaking, setSpeaking] = useState(false);
  useEffect(() => () => { if (speechSupported()) window.speechSynthesis.cancel(); }, []);
  if (!speechSupported()) return null;
  const toggle = () => {
    const synth = window.speechSynthesis;
    if (speaking) { synth.cancel(); setSpeaking(false); return; }
    synth.cancel();
    const utterance = new SpeechSynthesisUtterance(spokenSummary(report));
    // An Indian English voice when the device has one; otherwise the default.
    const voice = synth.getVoices().find(item => item.lang === 'en-IN') || synth.getVoices().find(item => item.lang.startsWith('en'));
    if (voice) utterance.voice = voice;
    utterance.lang = voice?.lang || 'en-IN';
    utterance.rate = 0.95;
    utterance.onend = () => setSpeaking(false);
    utterance.onerror = () => setSpeaking(false);
    setSpeaking(true);
    synth.speak(utterance);
  };
  return (
    <button type="button" className="button" aria-pressed={speaking} onClick={toggle}>
      {speaking ? <Square size={17} aria-hidden="true" /> : <Volume2 size={17} aria-hidden="true" />}
      {speaking ? 'Stop reading' : 'Read it aloud'}
    </button>
  );
}
