export default function ReportView({ state }) {
  if (!state.reportHtml) {
    return (
      <div className="p-4 text-faint italic font-mono text-[12px]">
        {state.started
          ? "the report will appear here when the pipeline completes…"
          : "waiting for scan to start…"}
      </div>
    );
  }
  return (
    <iframe
      title="Security audit report"
      sandbox=""
      srcDoc={state.reportHtml}
      className="w-full h-full bg-white border-0"
    />
  );
}
