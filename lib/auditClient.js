import auditClient from './auditClient.cjs';

export const {
  AuditUnavailableError,
  declaredHttpIntent,
  inspectionAuditPayload,
  createAuditClient,
  defaultAuditClient,
  parseBoolean,
  redactAuditValue,
  resolveAuditConfig,
} = auditClient;

export async function recordAuditEvent(event) {
  return defaultAuditClient.emit(event);
}
