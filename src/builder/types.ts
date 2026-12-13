export interface BuilderRequest {
  prompt: string;
  language?: "auto" | "typescript" | "python" | "go" | "cpp";
}

export interface SkillSecretDef {
  description: string;
  required?: boolean;
}

export interface BuilderResult {
  name: string;
  language: string;
  description: string;
  parameters: Record<string, unknown>;
  secrets?: Record<string, SkillSecretDef>;
  code: string;
  wrapperCode?: string;
  skillMd: string;
  validationOutput: string;
  success: boolean;
  smokeTest?: SmokeTestResult;
  attempts: number;
  retryLog?: string[];
  sampleArgs?: Record<string, unknown>;
}

export interface ValidationResult {
  valid: boolean;
  output: string;
  /** True when the checker itself (Python, Go, g++) is not installed: changing the code cannot help. */
  unavailable?: boolean;
}

export interface SmokeTestResult {
  passed: boolean;
  output: string;
  error?: string;
  duration: number;
  /**
   * Set when the skill uses something the test run does not have (network,
   * modules, stored keys, timers). Says what. Such a result is never `passed`.
   */
  notTested?: string;
  /** True when the failure is likely due to external resources (network, URLs), not code bugs */
  softFail?: boolean;
}
