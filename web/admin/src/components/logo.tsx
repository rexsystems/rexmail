export function Logo({ className }: { className?: string }) {
  return (
    <span className={className}>
      <svg viewBox="0 0 24 24" aria-hidden="true" className="inline-block size-5 align-[-4px]">
        <rect x="2.5" y="5" width="19" height="14" rx="2.5" fill="currentColor" className="text-primary" />
        <path d="M4.5 7.5 12 13l7.5-5.5" fill="none" stroke="var(--primary-foreground)" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <span className="ml-2 font-semibold tracking-tight">rexmail</span>
    </span>
  );
}
