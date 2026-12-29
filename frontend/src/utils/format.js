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
    case 'CRITICAL': return '#8B5CF6';
    case 'HIGH': return '#EF476F';
    case 'MEDIUM': return '#F59E0B';
    case 'LOW': return '#10B981';
    default: return '#64748B';
  }
};

export const decisionColor = (decision) => {
  switch (decision) {
    case 'ALLOW': return '#10B981';
    case 'BLOCK': return '#EF476F';
    case 'REQUIRE_HUMAN_APPROVAL': return '#F59E0B';
    default: return '#64748B';
  }
};

export const badgeClass = (value) => `badge badge-${String(value || '').toLowerCase()}`;

export const truncate = (text, max = 68) => {
  if (!text) return '—';
  return text.length > max ? `${text.slice(0, max)}…` : text;
};
