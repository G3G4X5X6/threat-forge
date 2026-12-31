export default function QueryError({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="empty" role="alert">
      <div className="error">{message}</div>
      {onRetry && (
        <button className="btn empty-action" type="button" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}
