import {
  AbortError,
  ApiError,
  ConfigError,
  DecodeError,
  ObservatoryClient,
  ObservatoryError,
  TimeoutError,
  TransportError,
  type ClientOptions,
} from "@stellar-observatory/client";

const options: ClientOptions = { baseUrl: "http://127.0.0.1:8080" };
const client: ObservatoryClient = new ObservatoryClient(options);
const apiError: ObservatoryError = new ApiError(429, "rate_limited", "slow down");
const configError: ConfigError = new ConfigError("bad config");
const abortError: AbortError = new AbortError();
const timeoutError: TimeoutError = new TimeoutError(5);
const transportError: TransportError = new TransportError("no transport");
const decodeError: DecodeError = new DecodeError("bad payload");

void client;
void apiError;
void configError;
void abortError;
void timeoutError;
void transportError;
void decodeError;
