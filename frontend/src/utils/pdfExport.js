import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import { formatDateTime } from './format';

export const downloadReportPdf = (report) => {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const stats = report.statistics || {};

  // Header Banner
  doc.setFillColor(8, 16, 34);
  doc.rect(0, 0, doc.internal.pageSize.getWidth(), 92, 'F');
  doc.setTextColor(6, 230, 255);
  doc.setFontSize(20);
  doc.setFont('helvetica', 'bold');
  doc.text('AgentShield AI', 40, 38);
  doc.setTextColor(241, 245, 249);
  doc.setFontSize(11);
  doc.setFont('helvetica', 'normal');
  doc.text('Autonomous AI Agent Security Assessment Report', 40, 58);
  doc.setTextColor(148, 163, 184);
  doc.setFontSize(9);
  doc.text(`Report ID: ${report.id}  |  Generated: ${formatDateTime(report.generatedAt)}  |  Range: ${report.dateRange}`, 40, 76);

  let y = 114;
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(14);
  doc.setFont('helvetica', 'bold');
  doc.text(report.title || 'Security Assessment Report', 40, y);
  y += 18;

  if (report.includesDemonstrationData) {
    doc.setFontSize(9);
    doc.setTextColor(180, 83, 9);
    doc.text('Note: This report includes clearly labelled demonstration dataset records.', 40, y);
    y += 16;
  }

  autoTable(doc, {
    startY: y,
    head: [['Metric', 'Value']],
    body: [
      ['Total Interactions', String(stats.totalInteractions ?? 0)],
      ['Safe (Allowed) Interactions', String(stats.safeInteractions ?? 0)],
      ['Blocked Interactions', String(stats.blockedInteractions ?? 0)],
      ['Pending Human Approvals', String(stats.pendingHumanApprovals ?? 0)],
      ['Permission Violations', String(stats.permissionViolations ?? 0)],
      ['Prompt Injection Attempts', String(stats.promptInjectionAttempts ?? 0)],
      ['Average Risk Score', `${stats.averageRiskScore ?? 0} / 100`],
    ],
    theme: 'striped',
    headStyles: { fillColor: [15, 34, 70] },
    margin: { left: 40, right: 40 },
  });

  y = doc.lastAutoTable.finalY + 20;

  const riskRows = Object.entries(report.riskDistribution || {}).map(([k, v]) => [k, String(v)]);
  if (riskRows.length) {
    autoTable(doc, {
      startY: y,
      head: [['Risk Level', 'Count']],
      body: riskRows,
      theme: 'grid',
      headStyles: { fillColor: [30, 64, 175] },
      margin: { left: 40, right: 40 },
    });
    y = doc.lastAutoTable.finalY + 20;
  }

  const threatRows = Object.entries(report.threatSummary || {}).map(([k, v]) => [k, String(v)]);
  if (threatRows.length) {
    autoTable(doc, {
      startY: y,
      head: [['Threat Category', 'Occurrences']],
      body: threatRows,
      theme: 'striped',
      headStyles: { fillColor: [109, 40, 217] },
      margin: { left: 40, right: 40 },
    });
    y = doc.lastAutoTable.finalY + 20;
  }

  const agentRows = (report.agentPerformance || []).map((a) => [
    a.agentName,
    a.type,
    String(a.totalInteractions),
    String(a.blockedCount),
    `${a.avgRiskScore}`,
    a.currentRiskLevel,
  ]);
  if (agentRows.length) {
    autoTable(doc, {
      startY: y,
      head: [['Agent', 'Type', 'Interactions', 'Blocked', 'Avg Risk', 'Risk Level']],
      body: agentRows,
      theme: 'grid',
      headStyles: { fillColor: [15, 34, 70] },
      margin: { left: 40, right: 40 },
    });
    y = doc.lastAutoTable.finalY + 20;
  }

  const recs = report.recommendations || [];
  if (recs.length) {
    autoTable(doc, {
      startY: y,
      head: [['#', 'Security Recommendations']],
      body: recs.map((r, i) => [String(i + 1), r]),
      theme: 'plain',
      headStyles: { fillColor: [16, 185, 129], textColor: 255 },
      margin: { left: 40, right: 40 },
    });
  }

  doc.save(`agentshield-report-${report.id}.pdf`);
};
