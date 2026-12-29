import { ShieldAlert } from 'lucide-react';

const EmptyState = ({ icon: Icon = ShieldAlert, title, description, action }) => (
  <div className="empty-state">
    <div style={{
      width: 56, height: 56, borderRadius: 16, margin: '0 auto',
      background: 'var(--primary-light)', border: '1px solid #BFDBFE',
      display: 'grid', placeItems: 'center', color: 'var(--primary)',
    }}>
      <Icon size={24} />
    </div>
    <h3>{title}</h3>
    <p style={{ maxWidth: 440, margin: '0 auto 16px', fontSize: 13.5, lineHeight: 1.55 }}>{description}</p>
    {action}
  </div>
);

export default EmptyState;
