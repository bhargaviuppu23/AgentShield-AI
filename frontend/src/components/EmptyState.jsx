import { ShieldAlert } from 'lucide-react';

const EmptyState = ({ icon: Icon = ShieldAlert, title, description, action }) => (
  <div className="empty-state">
    <div style={{
      width: 52, height: 52, borderRadius: 14, margin: '0 auto',
      background: 'rgba(6, 230, 255, 0.08)', border: '1px solid rgba(6, 230, 255, 0.25)',
      display: 'grid', placeItems: 'center', color: 'var(--accent-cyan)',
    }}>
      <Icon size={24} />
    </div>
    <h3>{title}</h3>
    <p style={{ maxWidth: 440, margin: '0 auto 16px', fontSize: 13.5, lineHeight: 1.55 }}>{description}</p>
    {action}
  </div>
);

export default EmptyState;
