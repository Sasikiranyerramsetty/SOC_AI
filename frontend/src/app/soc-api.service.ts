import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import {
  AlertListResponse,
  HealthResponse,
  InvestigationListResponse,
  InvestigationRecord,
  MitigationResponse,
  VerdictStats,
} from './models';

@Injectable({ providedIn: 'root' })
export class SocApiService {
  private readonly http = inject(HttpClient);

  getHealth(): Observable<HealthResponse> {
    return this.http.get<HealthResponse>('/health');
  }

  getAlerts(limit: number): Observable<AlertListResponse> {
    return this.http.get<AlertListResponse>(
      `/api/v1/alerts?limit=${limit}&source=${encodeURIComponent('Splunk')}`,
    );
  }

  getInvestigations(limit: number): Observable<InvestigationListResponse> {
    return this.http.get<InvestigationListResponse>(
      `/api/v1/investigations/?limit=${limit}`,
    );
  }

  getVerdictStats(): Observable<VerdictStats> {
    return this.http.get<VerdictStats>('/api/v1/analytics/verdict-stats');
  }

  getInvestigationById(investigationId: string): Observable<InvestigationRecord> {
    return this.http.get<InvestigationRecord>(
      `/api/v1/investigations/id/${encodeURIComponent(investigationId)}`,
    );
  }

  retryInvestigation(alertId: string): Observable<InvestigationRecord> {
    return this.http.post<InvestigationRecord>(
      `/api/v1/investigations/${encodeURIComponent(alertId)}`,
      {},
    );
  }

  getMitigations(ruleId: string): Observable<MitigationResponse> {
    return this.http.get<MitigationResponse>(
      `/api/v1/knowledge-base/${encodeURIComponent(ruleId)}/mitigations`,
    );
  }
}
