import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

export default function NotificationBanner({ notification, onDismiss }) {
  if (!notification) {
    return null;
  }

  const { type = 'info', title, message } = notification;
  const isError = type === 'error';
  const Icon = isError ? AlertCircle : type === 'success' ? CheckCircle2 : Info;

  return (
    <div
      className={`notice-banner notice-banner--${type}`}
      role={isError ? 'alert' : 'status'}
      aria-live={isError ? 'assertive' : 'polite'}
    >
      <div className="notice-banner__content">
        <Icon size={18} className="notice-banner__icon" aria-hidden="true" />
        <div className="notice-banner__text">
          {title && <strong className="notice-banner__title">{title}</strong>}
          <span>{message}</span>
        </div>
      </div>
      {onDismiss && (
        <button
          type="button"
          className="icon-btn notice-banner__close"
          onClick={onDismiss}
          aria-label="Dismiss notification"
        >
          <X size={16} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
