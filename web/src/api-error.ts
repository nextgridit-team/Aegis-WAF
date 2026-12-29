export class APIError extends Error {
  constructor(
    message: string,
    public status: number,
    // True when Aegis wrote the message for the operator. A proxy page or an
    // internal failure leaves it false.
    public operatorMessage = false,
  ) {
    super(message);
    this.name = "APIError";
  }
}

// A request that never produced an HTTP answer from the gateway: a network
// failure, a timeout or an unreachable server. The original error is kept as
// the cause for console logging and never shown to the operator.
export class GatewayUnavailableError extends Error {
  constructor(cause: unknown) {
    super("The gateway could not be reached.");
    this.name = "GatewayUnavailableError";
    this.cause = cause;
  }
}
