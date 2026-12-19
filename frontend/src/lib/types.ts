export type Verdict = "SAFE" | "LOW" | "MEDIUM" | "HIGH";

export interface Finding { field_name: string; value: string | number | boolean | null; category: string; privacy_sensitive: boolean; description: string }
export interface Metadata { scan_id: string; scanned_at: string; file_type: string; findings: Finding[]; unavailable_fields: string[]; limitations: string[] }
export interface AssessmentFinding { field_name: string; severity: "LOW" | "MEDIUM" | "HIGH"; points: number; explanation: string }
export interface Assessment { score: number; verdict: Verdict; scoring_method: string; findings: AssessmentFinding[]; recommendations: string[] }
export interface Steganography { detection_status: "SUPPORTED_PAYLOAD_DETECTED" | "SUSPICIOUS_PATTERNS" | "INCONCLUSIVE"; confidence_score: number; confidence_basis: string; suspicious_indicators: string[]; analysis_details: Record<string, number | number[]>; extracted_message?: string | null; limitations: string[] }
export interface ExternalLSBAnalysis { detection_status: "EXTERNAL_LSB_TEXT_CONFIRMED" | "SUSPICIOUS_PATTERNS" | "INCONCLUSIVE"; confidence_score: number; confidence_basis: string; suspicious_indicators: string[]; analysis_details: Record<string, number | string | number[] | string[]>; extracted_message?: string | null; extraction_method?: string | null; passphrase_note: string; limitations: string[] }
export interface AiExplanation { status: "generated" | "unavailable"; simple_explanation?: string | null; overall_risk_summary?: string | null; finding_explanations: { field_name: string; explanation: string }[]; practical_recommendations: string[]; unavailable_reason?: string | null }
export interface FullScan { metadata: Metadata; assessment: Assessment; steganography: Steganography | null; steganography_note: string; ai_explanation: AiExplanation }
export interface HistoryItem { scan_id: string; original_filename: string | null; file_type: string; scanned_at: string; risk_score: number | null; verdict: Verdict | null; findings_summary: { finding_fields?: string[]; categories?: string[]; privacy_sensitive_finding_count?: number; steganography_status?: string } | null }
export interface HistoryPage { items: HistoryItem[]; page: number; page_size: number; total: number }
export interface SupportedFormat { extension: string; media_types: string[]; kind: string }
export interface SupportedFormats { max_upload_bytes: number; formats: SupportedFormat[] }
export interface SanitizationReport { input_type: string; output_type: string; operations_succeeded: string[]; operations_not_verified: string[] }
