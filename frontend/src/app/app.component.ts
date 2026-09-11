import { CommonModule, DOCUMENT } from '@angular/common';
import { Component, ElementRef, OnDestroy, OnInit, ViewChild, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';

import {
  AlertRecord,
  AlertListResponse,
  EndpointTelemetry,
  HealthResponse,
  InvestigationListResponse,
  InvestigationRecord,
  MitigationResponse,
  SocValidation,
  SocValidationFeatures,
  VerdictStats,
} from './models';
import { SocApiService } from './soc-api.service';

const DASHBOARD_LIMIT = 15;
const SPLUNK_ALERTS_PATH = `/api/v1/alerts?limit=${DASHBOARD_LIMIT}&source=Splunk`;

interface ClickImpact {
  id: number;
  x: number;
  y: number;
}

interface RealtimeEvent {
  type: string;
  timestamp: string;
  alert_id?: string;
  investigation_id?: string;
  alert?: Partial<AlertRecord>;
  investigation?: InvestigationRecord;
}

@Component({
  selector: 'soc-root',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './app.component.html',
})
export class AppComponent implements OnInit, OnDestroy {
  private readonly api = inject(SocApiService);
  private readonly document = inject(DOCUMENT);

  @ViewChild('casePanel') private casePanel?: ElementRef<HTMLElement>;

  readonly dashboardLimit = DASHBOARD_LIMIT;
  readonly endpoints: Array<[string, string]> = [
    ['Health', '/health'],
    ['Alerts', SPLUNK_ALERTS_PATH],
    ['Investigations', `/api/v1/investigations/?limit=${DASHBOARD_LIMIT}`],
    ['Verdict Stats', '/api/v1/analytics/verdict-stats'],
    ['Mitigations', '/api/v1/knowledge-base/WEB-DIR-001/mitigations'],
  ];
  readonly pages = [
    { id: 'alerts', label: '1. Case Files', deck: 'Start here' },
    { id: 'overview', label: '2. Overview', deck: 'SOC posture' },
    { id: 'analytics', label: 'Analytics', deck: 'TP / FP stats' },
    { id: 'endpoints', label: 'Raw Data', deck: 'Only if needed' },
  ];

  health: HealthResponse | null = null;
  alertsResponse: AlertListResponse | null = null;
  investigationsResponse: InvestigationListResponse | null = null;
  mitigationResponse: MitigationResponse | null = null;
  alerts: AlertRecord[] = [];
  investigations: InvestigationRecord[] = [];
  stats: VerdictStats | null = null;
  alertTotal = 0;
  investigationTotal = 0;
  selectedAlertId: string | null = null;
  selectedInvestigation: InvestigationRecord | null = null;
  endpointTelemetry: Partial<Record<string, EndpointTelemetry>> = {};
  mitigationChip = 'waiting';
  mitigationGroups: Array<[string, string[]]> = [];
  responseActions: string[] = [];
  apiStatusText = 'Syncing';
  apiOnline = false;
  lastLiveSync = '—';
  alertFilter = '';
  verdictFilter = 'all';
  dateFilter = 'all';
  activePage = 'alerts';
  mitigationEndpointPath = '/api/v1/knowledge-base/WEB-DIR-001/mitigations';
  endpointResults: Record<string, unknown> = {};
  fxEnabled = true;
  loading = true;
  retryingAlertId: string | null = null;
  retryAnalysisError = '';
  realtimeConnected = false;
  clickImpacts: ClickImpact[] = [];

  private realtimeSocket: WebSocket | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private liveReloadTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;
  private dashboardReloadPending = false;
  private nextImpactId = 0;

  ngOnInit(): void {
    if (window.location.hostname === 'localhost') {
      const fastUrl = new URL(window.location.href);
      fastUrl.hostname = '127.0.0.1';
      window.location.replace(fastUrl.toString());
      return;
    }

    this.applyFxPreference();
    this.connectRealtime();
    void this.loadDashboard();
  }

  ngOnDestroy(): void {
    this.disconnectRealtime();
  }

  get backendVersion(): string {
    return `v${this.health?.version || '—'}`;
  }

  get totalAlerts(): number {
    return this.alertTotal || this.alerts.length;
  }

  get totalInvestigations(): number {
    if (this.stats?.raw_investigation_count !== undefined) {
      return this.stats.raw_investigation_count;
    }
    return this.investigationTotal || this.investigations.length;
  }

  get totalOutcomes(): number {
    return (
      this.stats?.unique_alert_count ??
      this.stats?.total_investigations ??
      this.totalInvestigations
    );
  }

  get truePositiveRate(): number {
    return this.stats?.true_positive_rate ?? 0;
  }

  get truePositiveCount(): number {
    return this.stats?.true_positive_count ?? 0;
  }

  get selectedAlert(): AlertRecord | null {
    if (!this.selectedAlertId) return null;
    return this.alerts.find((alert) => alert.alert_id === this.selectedAlertId) ?? null;
  }

  get currentPageLabel(): string {
    return this.pages.find((page) => page.id === this.activePage)?.label ?? 'Overview';
  }

  get analyticsCards(): Array<{ label: string; value: string | number; tone: string }> {
    return [
      { label: 'Unique alert outcomes', value: this.stats?.unique_alert_count ?? 0, tone: 'cyan' },
      { label: 'Raw investigations', value: this.stats?.raw_investigation_count ?? 0, tone: 'violet' },
      { label: 'True positive rate', value: `${this.truePositiveRate}%`, tone: 'green' },
      {
        label: 'Classified TP rate',
        value: `${this.stats?.classified_true_positive_rate ?? 0}%`,
        tone: 'yellow',
      },
      { label: 'False positives', value: this.stats?.false_positive_count ?? 0, tone: 'red' },
      { label: 'Needs review', value: this.stats?.needs_review_count ?? 0, tone: 'violet' },
    ];
  }

  get endpointResultEntries(): Array<{ name: string; path: string; data: unknown }> {
    const entries: Array<{ name: string; path: string; data: unknown }> = this.endpoints.map(([name, path]) => ({
      name,
      path,
      data: this.endpointResults[path] ?? { status: 'waiting for response' },
    }));

    if (!this.endpoints.some(([, path]) => path === this.mitigationEndpointPath)) {
      entries.push({
        name: 'Selected mitigation',
        path: this.mitigationEndpointPath,
        data:
          this.endpointResults[this.mitigationEndpointPath] ??
          this.mitigationResponse ??
          { status: 'waiting for response' },
      });
    }

    return entries;
  }

  get selectedAlertFacts(): Array<{ label: string; value: string | number }> {
    const alert = this.selectedAlert;
    if (!alert) return [];
    const facts: Array<{ label: string; value: string | number }> = [
      { label: 'Alert ID', value: alert.alert_id },
      { label: 'Rule', value: alert.rule_id },
      { label: 'Source', value: alert.source || '—' },
      { label: 'Severity', value: alert.severity || '—' },
      { label: 'Analysis status', value: alert.analysis_status || 'Pending' },
      { label: 'Received by SOC AI', value: this.fmtDate(alert.created_at) },
      { label: 'Investigation ID', value: alert.investigation_id || '—' },
    ];

    const splunkEventTime = alert.raw_alert?.['_time'];
    if (splunkEventTime !== undefined && splunkEventTime !== null) {
      facts.splice(5, 0, {
        label: 'Splunk event time',
        value: this.fmtEventTime(splunkEventTime),
      });
    }

    return facts;
  }

  get selectedAlertRawSummary(): Array<{ label: string; value: string }> {
    const raw = this.selectedAlert?.raw_alert ?? {};
    const fields = [
      'src_ip',
      'src',
      'dest_ip',
      'dest',
      'host',
      'attack_type',
      'attack_name',
      'attempts',
      'count',
      'unique_paths',
      'not_found',
      'valid_responses',
      'user_agent',
    ];
    return fields
      .map((field) => ({ label: field, value: raw[field] === undefined ? '' : String(raw[field]) }))
      .filter((item) => item.value);
  }

  get filteredAlerts(): AlertRecord[] {
    const text = this.normalize(this.alertFilter);
    const verdict = this.normalize(this.verdictFilter);

    return this.alerts.filter((alert) => {
      if (this.dateFilter !== 'all' && this.alertDateKey(alert.created_at) !== this.dateFilter) {
        return false;
      }

      const blob = this.normalize(
        [
          alert.alert_id,
          alert.rule_id,
          alert.severity,
          alert.source,
          alert.analysis_status,
          alert.verdict,
          alert.confidence_level,
        ].join(' '),
      );
      const verdictValue = this.normalize(
        alert.verdict || alert.analysis_status || 'pending',
      );
      return (!text || blob.includes(text)) && (verdict === 'all' || verdictValue.includes(verdict));
    });
  }

  get alertDateOptions(): Array<{ key: string; label: string; count: number }> {
    const counts = new Map<string, { label: string; count: number }>();

    for (const alert of this.alerts) {
      const key = this.alertDateKey(alert.created_at);
      const current = counts.get(key) ?? { label: this.alertDateLabel(alert.created_at), count: 0 };
      current.count += 1;
      counts.set(key, current);
    }

    return Array.from(counts.entries())
      .map(([key, value]) => ({
        key,
        label: value.label,
        count: value.count,
      }))
      .sort((a, b) => b.key.localeCompare(a.key));
  }

  get todayDateKey(): string {
    return this.alertDateKey(new Date().toISOString());
  }

  get todayAlertCount(): number {
    return this.alertDateOptions.find((option) => option.key === this.todayDateKey)?.count ?? 0;
  }

  get historicalAlertDateOptions(): Array<{ key: string; label: string; count: number }> {
    return this.alertDateOptions.filter((option) => option.key !== this.todayDateKey);
  }

  get visibleAlertCount(): number {
    return this.alertDateOptions.reduce((total, option) => total + option.count, 0);
  }

  get selectedDateLabel(): string {
    if (this.dateFilter === 'all') return 'All dates';
    if (this.dateFilter === this.todayDateKey) return 'Today';
    return this.alertDateOptions.find((option) => option.key === this.dateFilter)?.label ?? this.dateFilter;
  }

  setDateFilter(date: string): void {
    this.dateFilter = date;
  }

  get groupedFilteredAlerts(): Array<{ key: string; label: string; alerts: AlertRecord[] }> {
    const groups = new Map<string, { key: string; label: string; alerts: AlertRecord[] }>();

    for (const alert of this.filteredAlerts) {
      const key = this.alertDateKey(alert.created_at);
      const group = groups.get(key) ?? {
        key,
        label: this.alertDateLabel(alert.created_at),
        alerts: [],
      };
      group.alerts.push(alert);
      groups.set(key, group);
    }

    return Array.from(groups.values()).sort((a, b) => b.key.localeCompare(a.key));
  }

  get evidenceItems(): string[] {
    return this.asArray(this.selectedInvestigation?.evidence).map((item) =>
      this.describeValue(item),
    );
  }

  get recommendedActions(): string[] {
    return this.asArray(this.selectedInvestigation?.recommended_actions).map((item) =>
      this.describeValue(item),
    );
  }

  get nextSteps(): string[] {
    return this.asArray(this.selectedInvestigation?.next_steps).map((item) =>
      this.describeValue(item),
    );
  }

  get mitreItems(): string[] {
    return this.asArray(this.selectedInvestigation?.mitre_attack).map((item) => {
      if (this.isRecord(item)) {
        return [item['tactic'], item['technique_id'], item['name']]
          .filter(Boolean)
          .map((part) => String(part))
          .join(' · ');
      }
      return this.describeValue(item);
    });
  }

  get validation(): SocValidation | null {
    if (this.selectedInvestigation?.soc_validation) {
      return this.selectedInvestigation.soc_validation;
    }
    const raw = this.rawLlmResponse();
    const candidate = raw?.['soc_validation'];
    return this.isRecord(candidate) ? (candidate as SocValidation) : null;
  }

  get validationReasons(): string[] {
    return Array.isArray(this.validation?.reasons) ? this.validation.reasons : [];
  }

  get validationFeatures(): SocValidationFeatures {
    return this.validation?.features ?? {};
  }

  get aiVerdict(): string {
    const raw = this.rawLlmResponse();
    return (
      this.selectedInvestigation?.ai_verdict ||
      (typeof raw?.['ai_verdict'] === 'string' ? raw['ai_verdict'] : '') ||
      '—'
    );
  }

  get aiConfidence(): string | number {
    const raw = this.rawLlmResponse();
    return (
      this.selectedInvestigation?.ai_confidence_score ??
      (typeof raw?.['ai_confidence_score'] === 'number' ? raw['ai_confidence_score'] : '—')
    );
  }

  get policyVerdict(): string {
    return (
      this.selectedInvestigation?.policy_verdict ||
      this.validation?.policy_verdict ||
      this.selectedInvestigation?.verdict ||
      '—'
    );
  }

  get policyConfidence(): string | number {
    return (
      this.selectedInvestigation?.policy_confidence_score ??
      this.validation?.policy_confidence_score ??
      this.selectedInvestigation?.confidence_score ??
      '—'
    );
  }

  get guardrailAdjusted(): boolean {
    const raw = this.rawLlmResponse();
    return Boolean(
      this.selectedInvestigation?.guardrail_adjusted ??
        (typeof raw?.['guardrail_adjusted'] === 'boolean' ? raw['guardrail_adjusted'] : false),
    );
  }

  get guardrailReason(): string {
    const raw = this.rawLlmResponse();
    return (
      this.selectedInvestigation?.guardrail_reason ||
      (typeof raw?.['guardrail_reason'] === 'string' ? raw['guardrail_reason'] : '')
    );
  }

  async loadDashboard(): Promise<void> {
    const telemetry: Record<string, EndpointTelemetry> = {};
    const started = performance.now();

    try {
      this.loading = true;
      this.setStatus(true, 'Syncing');

      const [health, alertsData, investigationsData, stats] = await Promise.all([
        firstValueFrom(this.api.getHealth()),
        firstValueFrom(this.api.getAlerts(DASHBOARD_LIMIT)),
        firstValueFrom(this.api.getInvestigations(DASHBOARD_LIMIT)),
        firstValueFrom(this.api.getVerdictStats()),
      ]);

      const actualAlerts = (alertsData.alerts ?? []).filter((alert) =>
        this.isActualSplunkAlert(alert),
      );
      const actualAlertIds = new Set(actualAlerts.map((alert) => alert.alert_id));
      const actualInvestigations = (investigationsData.investigations ?? []).filter(
        (investigation) => actualAlertIds.has(investigation.alert_id),
      );
      const actualAlertsData: AlertListResponse = {
        ...alertsData,
        total: actualAlerts.length,
        alerts: actualAlerts,
      };
      const actualInvestigationsData: InvestigationListResponse = {
        ...investigationsData,
        total: actualInvestigations.length,
        investigations: actualInvestigations,
      };

      this.health = health;
      this.alertsResponse = actualAlertsData;
      this.investigationsResponse = actualInvestigationsData;
      this.alerts = actualAlerts;
      this.investigations = actualInvestigations;
      this.stats = stats;
      this.alertTotal = actualAlertsData.total;
      this.investigationTotal = actualInvestigationsData.total;
      this.lastLiveSync = new Date().toLocaleTimeString();

      telemetry['/health'] = { ok: true, ms: Math.round(performance.now() - started) };
      telemetry[SPLUNK_ALERTS_PATH] = { ok: true, ms: 0 };
      telemetry[`/api/v1/investigations/?limit=${DASHBOARD_LIMIT}`] = { ok: true, ms: 0 };
      telemetry['/api/v1/analytics/verdict-stats'] = { ok: true, ms: 0 };
      telemetry['/api/v1/knowledge-base/WEB-DIR-001/mitigations'] = { ok: true, ms: 0 };
      this.endpointResults = {
        ...this.endpointResults,
        '/health': health,
        [SPLUNK_ALERTS_PATH]: actualAlertsData,
        [`/api/v1/investigations/?limit=${DASHBOARD_LIMIT}`]: actualInvestigationsData,
        '/api/v1/analytics/verdict-stats': stats,
      };

      if (!this.selectedAlertId && this.alerts.length) {
        await this.selectAlert(this.defaultSelectedAlert());
      } else if (this.selectedAlert) {
        await this.loadSelectedInvestigation(this.selectedAlert);
      }

      this.endpointTelemetry = telemetry;
      this.setStatus(true, 'Online');
    } catch (error) {
      console.error(error);
      this.endpointTelemetry = {
        '/health': {
          ok: false,
          error: error instanceof Error ? error.message : String(error),
        },
      };
      this.setStatus(false, 'Degraded');
    } finally {
      this.loading = false;
      if (this.dashboardReloadPending) {
        this.dashboardReloadPending = false;
        this.scheduleLiveReload();
      }
    }
  }

  async selectAlert(alert: AlertRecord): Promise<void> {
    const changedAlert = this.selectedAlertId !== alert.alert_id;
    this.selectedAlertId = alert.alert_id;
    this.retryAnalysisError = '';
    if (changedAlert) {
      this.casePanel?.nativeElement.scrollTo({ top: 0, behavior: 'smooth' });
    }
    await this.loadSelectedInvestigation(alert);
    await this.loadMitigations(alert.rule_id);
    if (changedAlert) {
      this.casePanel?.nativeElement.scrollTo({ top: 0 });
    }
  }

  isFailedAlert(alert: AlertRecord | null): boolean {
    return this.normalize(alert?.analysis_status || '') === 'failed';
  }

  needsAnalystReview(alert: AlertRecord | null): boolean {
    if (!alert || !this.selectedInvestigation) return false;
    return this.normalize(this.selectedInvestigation.verdict || alert.verdict || '') === 'needs analyst review';
  }

  canRetryAnalysis(alert: AlertRecord | null): boolean {
    return this.isFailedAlert(alert) || this.needsAnalystReview(alert);
  }

  isRetryingAlert(alert: AlertRecord | null): boolean {
    return Boolean(alert && this.retryingAlertId === alert.alert_id);
  }

  async retryAnalysis(alert: AlertRecord): Promise<void> {
    if (!this.canRetryAnalysis(alert) || this.retryingAlertId) return;

    const alertId = alert.alert_id;
    this.retryingAlertId = alertId;
    this.retryAnalysisError = '';
    this.alerts = this.alerts.map((item) =>
      item.alert_id === alertId
        ? { ...item, analysis_status: 'In Progress', error_message: undefined }
        : item,
    );

    try {
      await firstValueFrom(this.api.retryInvestigation(alertId));
    } catch (error) {
      const failure = error as {
        error?: { detail?: unknown; message?: unknown } | string;
        message?: unknown;
        status?: number;
      };
      const detail =
        typeof failure.error === 'string'
          ? failure.error
          : failure.error?.detail ?? failure.error?.message ?? failure.message;
      this.retryAnalysisError =
        typeof detail === 'string'
          ? detail
          : failure.status === 0
            ? 'The backend connection was interrupted. Confirm Uvicorn is running, then retry.'
            : 'The retry could not be completed. The latest server reason is shown above.';
    } finally {
      this.retryingAlertId = null;
      await this.loadDashboard();
    }
  }

  async loadSelectedInvestigation(alert: AlertRecord): Promise<void> {
    this.selectedInvestigation =
      this.investigations.find(
        (investigation) => investigation.alert_id === alert.alert_id,
      ) ?? null;

    if (!this.selectedInvestigation && alert.investigation_id) {
      try {
        this.selectedInvestigation = await firstValueFrom(
          this.api.getInvestigationById(alert.investigation_id),
        );
      } catch (error) {
        console.warn(error);
      }
    }
  }

  async loadMitigations(ruleId: string): Promise<void> {
    this.mitigationChip = 'loading';
    this.mitigationEndpointPath = `/api/v1/knowledge-base/${ruleId}/mitigations`;
    try {
      const data: MitigationResponse = await firstValueFrom(this.api.getMitigations(ruleId));
      this.mitigationResponse = data;
      this.mitigationChip = data.rule_id || ruleId;
      this.mitigationGroups = Object.entries(data.recommended_mitigations || {});
      this.responseActions = data.response_actions || [];
      this.endpointResults = {
        ...this.endpointResults,
        [this.mitigationEndpointPath]: data,
        '/api/v1/knowledge-base/WEB-DIR-001/mitigations': data,
      };
    } catch (error) {
      console.warn(error);
      this.mitigationChip = 'error';
      this.mitigationGroups = [];
      this.responseActions = [
        error instanceof Error ? error.message : 'Could not load mitigation guidance.',
      ];
      this.endpointResults = {
        ...this.endpointResults,
        [this.mitigationEndpointPath]: {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        },
      };
    }
  }

  setPage(pageId: string): void {
    this.activePage = pageId;
  }

  isActualSplunkAlert(alert: AlertRecord): boolean {
    return this.normalize(alert.source || '') === 'splunk';
  }

  toggleFx(): void {
    this.applyFxPreference();
  }

  registerImpact(event: PointerEvent): void {
    if (
      !this.fxEnabled ||
      event.pointerType !== 'mouse' ||
      event.button !== 0 ||
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }

    const impact: ClickImpact = {
      id: ++this.nextImpactId,
      x: event.clientX,
      y: event.clientY,
    };

    this.clickImpacts = [...this.clickImpacts.slice(-7), impact];
    window.setTimeout(() => {
      this.clickImpacts = this.clickImpacts.filter((item) => item.id !== impact.id);
    }, 1050);
  }

  statusClass(): string {
    return this.apiOnline ? 'status-pill online' : 'status-pill degraded';
  }

  endpointClass(path: string): string {
    const result = this.endpointTelemetry[path];
    return `endpoint-row ${result?.ok ? 'ok' : 'failed'}`;
  }

  endpointText(path: string): string {
    const result = this.endpointTelemetry[path];
    if (!result) return `${path} · waiting`;
    return result.ok ? `${path} · ${result.ms ?? 0}ms` : `${path} · ${result.error || 'error'}`;
  }

  pillClasses(value?: string | null): string[] {
    const label = value || 'unknown';
    return ['pill', this.normalize(label).replace(/\s+/g, '-') || 'unknown'];
  }

  fmtDate(value?: string): string {
    if (!value) return '—';
    const date = this.parseApiDate(value);
    if (Number.isNaN(date.getTime())) return value;
    return this.formatLocalDate(date);
  }

  fmtEventTime(value: unknown): string {
    const numericValue = Number(value);
    if (Number.isFinite(numericValue) && numericValue > 0) {
      return this.formatLocalDate(new Date(numericValue * 1000));
    }
    return typeof value === 'string' ? this.fmtDate(value) : '—';
  }

  private formatLocalDate(date: Date): string {
    return date.toLocaleString([], {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      timeZoneName: 'short',
    });
  }

  alertDateKey(value?: string): string {
    if (!value) return 'unknown';
    const date = this.parseApiDate(value);
    if (Number.isNaN(date.getTime())) return 'unknown';
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, '0');
    const day = String(date.getDate()).padStart(2, '0');
    return `${year}-${month}-${day}`;
  }

  alertDateLabel(value?: string): string {
    if (!value) return 'Unknown date';
    const date = this.parseApiDate(value);
    if (Number.isNaN(date.getTime())) return 'Unknown date';
    return date.toLocaleDateString([], {
      weekday: 'short',
      month: 'short',
      day: '2-digit',
      year: 'numeric',
    });
  }

  normalize(value = ''): string {
    return String(value).trim().toLowerCase().replace(/[_-]/g, ' ');
  }

  private parseApiDate(value: string): Date {
    let normalized = value.trim();
    const isIsoDateTime = /^\d{4}-\d{2}-\d{2}T/.test(normalized);
    const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(normalized);

    // PyMongo historically returned UTC datetimes without tzinfo, which were
    // serialized without a trailing Z. Treat those legacy values as UTC.
    if (isIsoDateTime && !hasTimezone) {
      normalized = `${normalized}Z`;
    }

    return new Date(normalized);
  }

  private defaultSelectedAlert(): AlertRecord {
    return this.alerts[0];
  }

  private setStatus(ok: boolean, text: string): void {
    this.apiOnline = ok;
    this.apiStatusText = ok && text === 'Online' && this.realtimeConnected ? 'Live' : text;
  }

  private applyFxPreference(): void {
    this.document.body.classList.toggle('fx-off', !this.fxEnabled);
  }

  private connectRealtime(): void {
    if (this.realtimeSocket) return;

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const socket = new WebSocket(`${protocol}//${window.location.host}/api/v1/ws/alerts`);
    this.realtimeSocket = socket;

    socket.onopen = () => {
      this.realtimeConnected = true;
      this.reconnectAttempt = 0;
      if (this.apiOnline) this.apiStatusText = 'Live';
    };

    socket.onmessage = (message) => {
      try {
        const event = JSON.parse(String(message.data)) as RealtimeEvent;
        if (!event.type.startsWith('connection.')) {
          this.applyRealtimeEvent(event);
          this.scheduleLiveReload();
        }
      } catch (error) {
        console.warn('Ignored invalid realtime event', error);
      }
    };

    socket.onerror = () => socket.close();
    socket.onclose = () => {
      if (this.realtimeSocket !== socket) return;
      this.realtimeSocket = null;
      this.realtimeConnected = false;
      if (this.apiOnline) this.apiStatusText = 'Reconnecting';
      this.scheduleReconnect();
    };
  }

  private applyRealtimeEvent(event: RealtimeEvent): void {
    if (event.alert_id && event.alert) {
      this.alerts = this.alerts.map((alert) =>
        alert.alert_id === event.alert_id ? { ...alert, ...event.alert } : alert,
      );
      if (this.alertsResponse) {
        this.alertsResponse = {
          ...this.alertsResponse,
          alerts: this.alerts,
        };
      }
    }

    if (event.investigation) {
      const incoming = event.investigation;
      const existingIndex = this.investigations.findIndex(
        (investigation) => investigation.investigation_id === incoming.investigation_id,
      );
      this.investigations =
        existingIndex >= 0
          ? this.investigations.map((investigation, index) =>
              index === existingIndex ? incoming : investigation,
            )
          : [incoming, ...this.investigations];

      if (incoming.alert_id === this.selectedAlertId) {
        this.selectedInvestigation = incoming;
      }
    }
  }

  private scheduleLiveReload(): void {
    if (this.liveReloadTimer) clearTimeout(this.liveReloadTimer);
    this.liveReloadTimer = setTimeout(() => {
      this.liveReloadTimer = null;
      if (this.loading) {
        this.dashboardReloadPending = true;
        return;
      }
      void this.loadDashboard();
    }, 150);
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer) return;
    const delay = Math.min(1000 * 2 ** this.reconnectAttempt, 30000);
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connectRealtime();
    }, delay);
  }

  private disconnectRealtime(): void {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.liveReloadTimer) clearTimeout(this.liveReloadTimer);
    this.reconnectTimer = null;
    this.liveReloadTimer = null;

    const socket = this.realtimeSocket;
    this.realtimeSocket = null;
    if (socket) {
      socket.onclose = null;
      socket.close();
    }
  }

  private rawLlmResponse(): Record<string, unknown> | null {
    const raw = this.selectedInvestigation?.raw_llm_response;
    if (this.isRecord(raw)) return raw;
    if (typeof raw !== 'string') return null;
    try {
      const parsed: unknown = JSON.parse(raw);
      return this.isRecord(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  private asArray(value: unknown): unknown[] {
    if (Array.isArray(value)) return value;
    if (typeof value === 'string') {
      try {
        const parsed: unknown = JSON.parse(value);
        return Array.isArray(parsed) ? parsed : value ? [value] : [];
      } catch {
        return value ? [value] : [];
      }
    }
    return value === undefined || value === null ? [] : [value];
  }

  private describeValue(value: unknown): string {
    if (value === undefined || value === null) return '—';
    if (typeof value === 'string') return value;
    if (typeof value === 'number' || typeof value === 'boolean') return String(value);
    if (this.isRecord(value)) {
      return Object.values(value)
        .filter((part) => part !== undefined && part !== null && part !== '')
        .map((part) => String(part))
        .join(' · ');
    }
    return JSON.stringify(value);
  }

  private isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
  }
}
