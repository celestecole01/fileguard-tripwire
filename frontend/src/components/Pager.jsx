export default function Pager({ page, size, total, onPage }) {
  const pages = Math.max(1, Math.ceil((total || 0) / size));
  const btn = "rounded border border-slate-700 px-2 py-1 hover:bg-slate-800 disabled:opacity-40";
  return (
    <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
      <span>{total || 0} result(s)</span>
      <div className="flex items-center gap-2">
        <button type="button" className={btn} disabled={page <= 1} onClick={() => onPage(page - 1)}>
          Previous
        </button>
        <span>
          Page {page} / {pages}
        </span>
        <button type="button" className={btn} disabled={page >= pages} onClick={() => onPage(page + 1)}>
          Next
        </button>
      </div>
    </div>
  );
}
