export function ErrorNote({ error }) {
  if (!error) return null;
  return (
    <div role="alert" className="rounded border border-red-700 bg-red-950/60 px-3 py-2 text-sm text-red-200">
      {error.message || String(error)}
    </div>
  );
}

export function Loading({ label = "Loading" }) {
  return <p className="py-6 text-center text-sm text-slate-400">{label}\u2026</p>;
}

export function Empty({ children }) {
  return <p className="py-6 text-center text-sm text-slate-400">{children}</p>;
}

export function Panel({ title, actions, children }) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-300">{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}
