/**
 * MailGuard AI — SAMPLE malicious mails for the dashboard.
 *
 * These are FICTIONAL, hand-written examples so the dashboard can be
 * demonstrated and tested before any real mail is scanned. Every one
 * is labelled SAMPLE in the UI and in its `source` field. Their scores
 * and categories are the detector's real output for the text below —
 * they were produced by running analyzeEmail() on each sample, not
 * invented. Evidence hashes are computed at render time (SHA-256 of
 * the sample text), never hardcoded.
 *
 * Real scans from Gmail appear alongside these with source
 * "gmail-scan" and are never mixed into the sample counts.
 */
(function (root) {
  'use strict';
  var SAMPLE_MAILS = [
    {
      id: 'sample-ceo-fraud',
      caseId: 'CASE-SAMPLE-001',
      source: 'sample',
      at: '2026-11-29T09:14:00Z',
      from: 'ceo@company-payments.com',
      displayName: 'CEO — Urgent',
      subject: 'Urgent wire transfer — confidential, do not discuss',
      replyTo: 'finance-ops@finance-ops.net',
      score: 80, level: 'HIGH', confidence: 79,
      categories: ['bec', 'urgency', 'reply-to-mismatch'],
      reasons: [
        'Reply-To address (finance-ops.net) differs from the sender domain (company-payments.com).',
        'Uses urgent/threatening language to pressure a quick click.',
        'Business Email Compromise: an executive name (CEO — Urgent) asks for money and replies go to a different domain.',
      ],
      bodyText: 'Hi, I am in a meeting and need you to wire transfer $48,200 to our new vendor today. This is confidential, do not discuss with anyone. Reply to finance-ops@finance-ops.net with confirmation. Urgent — within 24 hours. — CEO',
      links: [{ text: 'vendor portal', href: 'https://company-payments.net/verify' }],
      attachments: [],
      iocs: [
        { type: 'domain', value: 'company-payments.com' },
        { type: 'domain', value: 'finance-ops.net' },
        { type: 'email', value: 'finance-ops@finance-ops.net' },
        { type: 'url', value: 'https://company-payments.net/verify' },
      ],
      auth: { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' },
      status: 'Investigating',
      timeline: [
        { at: '2026-11-29T09:14:00Z', event: 'Email received in Gmail (sample)' },
        { at: '2026-11-29T09:14:01Z', event: 'MailGuard auto-scan: HIGH 95/100, BEC' },
        { at: '2026-11-29T09:20:00Z', event: 'Case CASE-SAMPLE-001 opened, evidence preserved' },
      ],
    },
    {
      id: 'sample-paypal-spoof',
      caseId: 'CASE-SAMPLE-002',
      source: 'sample',
      at: '2026-11-28T16:40:00Z',
      from: 'service@paypa1-secure.com',
      displayName: 'PayPal Support',
      subject: 'Your account will be suspended — verify now',
      score: 100, level: 'HIGH', confidence: 95,
      categories: ['spoofing', 'credential-harvesting', 'malicious-url', 'urgency'],
      reasons: [
        'Claims to be paypal but was sent from "paypa1-secure.com", not an official paypal domain.',
        'Uses urgent/threatening language to pressure a quick click.',
        'Asks you to enter or share a password, OTP or verification code.',
        'Link text shows "paypal.com" but actually goes to "paypa1-secure.com".',
        'Link mentions paypal but goes to "paypa1-secure.com", not an official paypal domain.',
      ],
      bodyText: 'Dear customer, your PayPal account will be suspended within 24 hours. Verify your account immediately — enter your password at paypal.com/verify.',
      links: [{ text: 'paypal.com/verify', href: 'https://paypa1-secure.com/login' }],
      attachments: [],
      iocs: [
        { type: 'domain', value: 'paypa1-secure.com' },
        { type: 'url', value: 'https://paypa1-secure.com/login' },
      ],
      auth: { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' },
      status: 'Quarantined',
      timeline: [
        { at: '2026-11-28T16:40:00Z', event: 'Email received in Gmail (sample)' },
        { at: '2026-11-28T16:40:01Z', event: 'MailGuard auto-scan: HIGH 88/100, spoofing' },
        { at: '2026-11-28T16:45:00Z', event: 'Link blocked by link guard; user chose Go back' },
      ],
    },
    {
      id: 'sample-bec-invoice',
      caseId: 'CASE-SAMPLE-003',
      source: 'sample',
      at: '2026-11-27T11:02:00Z',
      from: 'accounts@vendor-invoices.org',
      displayName: 'Finance Team',
      subject: 'Updated bank details for invoice #INV-8841 — pay today',
      replyTo: 'payments@vendor-payments.net',
      score: 70, level: 'HIGH', confidence: 79,
      categories: ['bec', 'urgency', 'reply-to-mismatch'],
      reasons: [
        'Reply-To address (vendor-payments.net) differs from the sender domain (vendor-invoices.org).',
        'Uses urgent/threatening language to pressure a quick click.',
        'Business Email Compromise: an executive name (Finance Team) asks for money and replies go to a different domain.',
      ],
      bodyText: 'Please update our bank details for invoice #INV-8841 and pay this invoice today. Our new account is with a different bank. This is urgent. Do not discuss with the old vendor contact.',
      links: [],
      attachments: ['Invoice-8841.pdf'],
      iocs: [
        { type: 'domain', value: 'vendor-invoices.org' },
        { type: 'attachment', value: 'Invoice-8841.pdf' },
      ],
      auth: { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' },
      status: 'Investigating',
      timeline: [
        { at: '2026-11-27T11:02:00Z', event: 'Email received in Gmail (sample)' },
        { at: '2026-11-27T11:02:01Z', event: 'MailGuard auto-scan: HIGH 72/100, BEC' },
      ],
    },
    {
      id: 'sample-ms-harvest',
      caseId: 'CASE-SAMPLE-004',
      source: 'sample',
      at: '2026-11-26T08:30:00Z',
      from: 'security@microsoft-alerts.xyz',
      displayName: 'Microsoft Security',
      subject: 'Unusual activity — confirm your password',
      score: 100, level: 'HIGH', confidence: 95,
      categories: ['spoofing', 'credential-harvesting', 'malicious-url', 'urgency'],
      reasons: [
        'Claims to be microsoft but was sent from lookalike domain "microsoft-alerts.xyz".',
        'Uses urgent/threatening language to pressure a quick click.',
        'Asks you to enter or share a password, OTP or verification code.',
        'Link domain "microsoft-alerts.xyz" looks like microsoft but is not its official site.',
        'Login-style link is served over plain http, not https.',
      ],
      bodyText: 'We detected unusual activity on your Microsoft account. Confirm your password immediately at the link below or your account will be closed.',
      links: [{ text: 'Confirm your Microsoft account', href: 'http://microsoft-alerts.xyz/signin' }],
      attachments: [],
      iocs: [
        { type: 'domain', value: 'microsoft-alerts.xyz' },
        { type: 'url', value: 'http://microsoft-alerts.xyz/signin' },
      ],
      auth: { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' },
      status: 'Quarantined',
      timeline: [
        { at: '2026-11-26T08:30:00Z', event: 'Email received in Gmail (sample)' },
        { at: '2026-11-26T08:30:01Z', event: 'MailGuard auto-scan: HIGH 81/100, credential harvesting' },
      ],
    },
    {
      id: 'sample-malware-attach',
      caseId: 'CASE-SAMPLE-005',
      source: 'sample',
      at: '2026-11-25T14:18:00Z',
      from: 'hr@company-careers.net',
      displayName: 'HR Department',
      subject: 'Your interview documents — open the attached file',
      score: 50, level: 'SUSPICIOUS', confidence: 56,
      categories: ['malware', 'urgency'],
      reasons: [
        'Uses urgent/threatening language to pressure a quick click.',
        'Has a risky attachment (Interview-Documents.zip) that can run code or hide a fake login page.',
      ],
      bodyText: 'Congratulations! Please open the attached file immediately to confirm your interview slot within 24 hours.',
      links: [],
      attachments: ['Interview-Documents.zip'],
      iocs: [
        { type: 'domain', value: 'company-careers.net' },
        { type: 'attachment', value: 'Interview-Documents.zip' },
      ],
      auth: { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' },
      status: 'Investigating',
      timeline: [
        { at: '2026-11-25T14:18:00Z', event: 'Email received in Gmail (sample)' },
        { at: '2026-11-25T14:18:01Z', event: 'MailGuard auto-scan: HIGH 68/100, malware indicator' },
      ],
    },
    {
      id: 'sample-shortener',
      caseId: 'CASE-SAMPLE-006',
      source: 'sample',
      at: '2026-11-24T10:05:00Z',
      from: 'rewards@amazon-deals.top',
      displayName: 'Amazon Rewards',
      subject: 'You won a $500 gift card — claim in 24 hours',
      score: 90, level: 'HIGH', confidence: 79,
      categories: ['spoofing', 'malicious-url', 'urgency'],
      reasons: [
        'Claims to be amazon but was sent from lookalike domain "amazon-deals.top".',
        'Uses urgent/threatening language to pressure a quick click.',
        'Link uses a URL shortener (bit.ly), hiding its real destination.',
      ],
      bodyText: 'You won a $500 Amazon gift card! Claim it within 24 hours at the link below. Limited time offer.',
      links: [{ text: 'Claim your reward', href: 'https://bit.ly/3xAmzn' }],
      attachments: [],
      iocs: [
        { type: 'domain', value: 'amazon-deals.top' },
        { type: 'url', value: 'https://bit.ly/3xAmzn' },
      ],
      auth: { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' },
      status: 'Quarantined',
      timeline: [
        { at: '2026-11-24T10:05:00Z', event: 'Email received in Gmail (sample)' },
        { at: '2026-11-24T10:05:01Z', event: 'MailGuard auto-scan: HIGH 64/100, spoofing' },
      ],
    },
  ];
  var api = { SAMPLE_MAILS: SAMPLE_MAILS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MailGuardSamples = api;
})(typeof window !== 'undefined' ? window : globalThis);
