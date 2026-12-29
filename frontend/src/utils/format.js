export const formatDateTime = (iso) => {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
};

export const formatCategory = (cat) => {
  if (!cat) return 'Unknown';
  return String(cat)
    .toLowerCase()
    .split('_')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
};

export const riskColor = (level) => {
  switch (level) {
    case 'CRITICAL': return '#ef4444';
    case 'HIGH': return '#f97316';
    case 'MEDIUM': return '#f59e0b';
    case 'LOW': return '#10b981';
    default: return '#64748b';
  }
};

export const decisionColor = (decision) => {
  switch (decision) {
    case 'ALLOW': return '#10b981';
    case 'BLOCK': return '#ef4444';
    case 'REQUIRE_HUMAN_APPROVAL': return '#f59e0b';
    default: return '#64748b';
  }
};

export const badgeClass = (value) => `badge badge-${String(value || '').toLowerCase()}`;

export const truncate = (text, max = 68) => {
  if (!text) return '—';
  return text.length > max ? `${text.slice(0, max)}…` : text;
};
