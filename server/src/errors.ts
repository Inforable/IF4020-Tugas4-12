export type ErrorCode =
  | 'VALIDATION_ERROR'
  | 'INVALID_BASE64'
  | 'INVALID_SEAL_OBJECT'
  | 'CONTEXT_MISMATCH'
  | 'ACCOUNT_ALREADY_ACTIVE'
  | 'ACCOUNT_NOT_FOUND'
  | 'INVALID_PRODUCT'
  | 'INVALID_DISCOUNT'
  | 'BATCH_CAPACITY_EXCEEDED'
  | 'NOT_FOUND'
  | 'PAYLOAD_TOO_LARGE'
  | 'INTERNAL_ERROR';

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: ErrorCode,
    message: string,
  ) {
    super(message);
  }
}
export const badRequest = (code: ErrorCode, message: string) => new ApiError(400, code, message);
export const notFound = (code: ErrorCode, message: string) => new ApiError(404, code, message);
