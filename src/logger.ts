import type { LogLevel } from 'effect';

import { Context, Effect, Layer, Logger, Option, References } from 'effect';

/**
 * Structured scalar or string-list value emitted in `@yieldkit/mcp-auth` log fields.
 */
export type McpAuthLogFieldValue =
  | string
  | number
  | boolean
  | null
  | undefined
  | ReadonlyArray<string>;

/**
 * Structured log fields attached to `@yieldkit/mcp-auth` log events. Sensitive credentials such as
 * raw Bearer tokens and `Authorization` headers are never included.
 */
export type McpAuthLogFields = Readonly<Record<string, McpAuthLogFieldValue>>;

/**
 * Single log-level method on a custom `McpAuthLogger`. May perform synchronous side effects (such
 * as calling Pino, Winston, or a custom sink), return a `Promise<void>` (whose rejections are
 * fault-isolated), or return an `Effect.Effect<void>` that runs inside the current fiber.
 */
export type McpAuthLogMethod = (
  message: string,
  fields?: McpAuthLogFields,
) => void | Promise<void> | Effect.Effect<void>;

/**
 * Logger interface accepted by `makeMcpAuthMiddleware`, `makeJwtTokenVerifier`,
 * `makeOktaTokenVerifier`, and `makeMcpAuthLoggerLayer`. All methods are optional so callers can
 * subscribe only to the levels they care about (for example `{ warn, error }`).
 */
export type McpAuthLogger = {
  /**
   * Emits a debug event (successful authentication, missing token challenges).
   */
  readonly debug?: McpAuthLogMethod | undefined;

  /**
   * Emits an informational operational event.
   */
  readonly info?: McpAuthLogMethod | undefined;

  /**
   * Emits a warning event (malformed headers, invalid/inactive tokens, insufficient scopes,
   * header/body mismatches).
   */
  readonly warn?: McpAuthLogMethod | undefined;

  /**
   * Emits an error event.
   */
  readonly error?: McpAuthLogMethod | undefined;
};

/**
 * Severity level supported by `emitAuthLog`.
 */
export type McpAuthLogLevel = 'debug' | 'info' | 'warn' | 'error';

/**
 * Options for `fromEffectLogger`.
 */
export type FromEffectLoggerOptions = {
  /**
   * Optional minimum Effect log level applied when invoking the wrapped `Logger.Logger`. When
   * omitted, the calling fiber's `References.MinimumLogLevel` applies.
   */
  readonly minLevel?: LogLevel.Severity | undefined;
};

/**
 * Mapping from `McpAuthLogLevel` to Effect's `LogLevel.Severity`.
 */
const EFFECT_SEVERITY_BY_LEVEL: Readonly<Record<McpAuthLogLevel, LogLevel.Severity>> = {
  /**
   * Debug severity for successful authentication and missing-token challenges.
   */
  debug: 'Debug',

  /**
   * Info severity for general operational events.
   */
  info: 'Info',

  /**
   * Warn severity for rejected headers, invalid tokens, and scope mismatches.
   */
  warn: 'Warn',

  /**
   * Error severity for unexpected auth failures.
   */
  error: 'Error',
};

/**
 * Optional Effect `Context.Service` supplying a default `McpAuthLogger` to every middleware and
 * verifier running in the fiber when `config.logger` is not set explicitly.
 */
export class McpAuthLoggerService extends Context.Service<McpAuthLoggerService, McpAuthLogger>()(
  '@yieldkit/mcp-auth/McpAuthLogger',
) {}

/**
 * Removes `undefined` entries from `fields` so custom loggers and Effect log annotations receive
 * only populated values.
 */
const compactFields = (fields: McpAuthLogFields | undefined): McpAuthLogFields | undefined => {
  if (fields === undefined) {
    return undefined;
  }

  const entries = Object.entries(fields).filter(([, value]) => value !== undefined);
  if (entries.length === 0) {
    return undefined;
  }

  return Object.fromEntries(entries);
};

/**
 * Emits a structured log line through Effect's ambient fiber logger with compacted annotations.
 */
const emitAmbientLog = (
  level: McpAuthLogLevel,
  message: string,
  fields?: McpAuthLogFields,
): Effect.Effect<void> => {
  const baseLog = Effect.logWithLevel(EFFECT_SEVERITY_BY_LEVEL[level])(message);
  const compacted = compactFields(fields);
  if (compacted === undefined) {
    return baseLog;
  }

  return baseLog.pipe(Effect.annotateLogs(compacted));
};

/**
 * Emits a structured log line through an isolated Effect `Logger` set with an optional minimum
 * level override.
 */
const emitToEffectLoggerSet = (
  loggers: ReadonlySet<Logger.Logger<unknown, unknown>>,
  minLevel: LogLevel.Severity | undefined,
  level: McpAuthLogLevel,
  params: { readonly message: string; readonly fields?: McpAuthLogFields | undefined },
): Effect.Effect<void> => {
  const logged = emitAmbientLog(level, params.message, params.fields).pipe(
    Effect.provideService(Logger.CurrentLoggers, loggers),
  );
  if (minLevel === undefined) {
    return logged;
  }

  return logged.pipe(Effect.provideService(References.MinimumLogLevel, minLevel));
};

/**
 * Default logger used when neither `config.logger` nor `McpAuthLoggerService` is provided. Routes
 * all events through Effect's ambient logger (`Effect.logWithLevel` + `Effect.annotateLogs`), so
 * applications using `@yieldkit/logger` or Effect's built-in logger receive structured logs
 * automatically.
 */
export const defaultMcpAuthLogger: McpAuthLogger = {
  /**
   * Emits a `Debug` event through Effect's ambient logger.
   */
  debug: (message, fields) => emitAmbientLog('debug', message, fields),

  /**
   * Emits an `Info` event through Effect's ambient logger.
   */
  info: (message, fields) => emitAmbientLog('info', message, fields),

  /**
   * Emits a `Warn` event through Effect's ambient logger.
   */
  warn: (message, fields) => emitAmbientLog('warn', message, fields),

  /**
   * Emits an `Error` event through Effect's ambient logger.
   */
  error: (message, fields) => emitAmbientLog('error', message, fields),
};

/**
 * No-op `McpAuthLogger` that discards all authentication log events.
 */
export const noopMcpAuthLogger: McpAuthLogger = {};

/**
 * Adapts an Effect `Logger.Logger` instance (for example one created with `Logger.make` or
 * `@yieldkit/logger`'s `makeJsonLogger` / `makeConsoleLogger`) into an `McpAuthLogger` that writes
 * strictly to that logger instance without replacing the rest of the fiber's logging
 * configuration.
 */
export const fromEffectLogger = (
  logger: Logger.Logger<unknown, unknown>,
  options?: FromEffectLoggerOptions,
): McpAuthLogger => {
  const loggers: ReadonlySet<Logger.Logger<unknown, unknown>> = new Set([logger]);
  const minLevel = options?.minLevel;
  return {
    debug: (message, fields) =>
      emitToEffectLoggerSet(loggers, minLevel, 'debug', { message, fields }),
    info: (message, fields) =>
      emitToEffectLoggerSet(loggers, minLevel, 'info', { message, fields }),
    warn: (message, fields) =>
      emitToEffectLoggerSet(loggers, minLevel, 'warn', { message, fields }),
    error: (message, fields) =>
      emitToEffectLoggerSet(loggers, minLevel, 'error', { message, fields }),
  };
};

/**
 * Creates a `Layer` providing `logger` via `McpAuthLoggerService` so every MCP auth middleware and
 * token verifier in the application uses that logger instance unless overridden by
 * `config.logger`.
 */
export const makeMcpAuthLoggerLayer = (logger: McpAuthLogger): Layer.Layer<McpAuthLoggerService> =>
  Layer.succeed(McpAuthLoggerService, logger);

/**
 * Strips any query string (`?...`) or fragment (`#...`) from a URI or operation target before
 * writing it to authentication logs so URL query secrets are never logged.
 */
export const stripUriQueryAndFragment = (value: string): string => {
  const queryIndex = value.indexOf('?');
  const fragmentIndex = value.indexOf('#');
  if (queryIndex === -1 && fragmentIndex === -1) {
    return value;
  }

  if (queryIndex === -1) {
    return value.slice(0, fragmentIndex);
  }

  if (fragmentIndex === -1) {
    return value.slice(0, queryIndex);
  }

  return value.slice(0, Math.min(queryIndex, fragmentIndex));
};

/**
 * Resolves the active logger (explicit override -> `McpAuthLoggerService` ->
 * `defaultMcpAuthLogger`) and emits one fault-isolated log event. Errors thrown or failed by a
 * custom logger are ignored so logging never breaks authentication or leaks internal exceptions.
 */
export const emitAuthLog = (
  explicitLogger: McpAuthLogger | undefined,
  level: McpAuthLogLevel,
  message: string,
  fields?: McpAuthLogFields,
): Effect.Effect<void> =>
  Effect.gen(function* () {
    const logger = yield* resolveLogger(explicitLogger);
    const compacted = compactFields(fields);
    yield* invokeLogHandler(logger, level, message, compacted);
  });

/**
 * Resolves which `McpAuthLogger` should handle a log event: explicit option first, then fiber
 * `McpAuthLoggerService`, then `defaultMcpAuthLogger`.
 */
const resolveLogger = (explicitLogger: McpAuthLogger | undefined): Effect.Effect<McpAuthLogger> => {
  if (explicitLogger !== undefined) {
    return Effect.succeed(explicitLogger);
  }

  return Effect.map(Effect.serviceOption(McpAuthLoggerService), (service) =>
    Option.getOrElse(service, () => defaultMcpAuthLogger),
  );
};

/**
 * Type guard identifying a thenable (`PromiseLike`) returned by an `async` custom logger method.
 */
const isPromiseLike = (value: unknown): value is PromiseLike<unknown> =>
  value !== null &&
  (typeof value === 'object' || typeof value === 'function') &&
  'then' in value &&
  typeof value.then === 'function';

/**
 * Looks up and invokes a sync, async, or Effect-returning `McpAuthLogMethod` with `logger` bound as
 * `this`, ignoring any getter/sync throw, rejected Promise, or Effect failure/defect so
 * authentication flows stay resilient.
 */
const invokeLogHandler = (
  logger: McpAuthLogger,
  level: McpAuthLogLevel,
  message: string,
  fields: McpAuthLogFields | undefined,
): Effect.Effect<void> =>
  Effect.suspend(() => {
    const handler = logger[level];
    if (handler === undefined) {
      return Effect.void;
    }

    const result =
      fields === undefined ? handler.call(logger, message) : handler.call(logger, message, fields);
    if (Effect.isEffect(result)) {
      return result;
    }

    if (isPromiseLike(result)) {
      void result.then(undefined, () => undefined);
    }

    return Effect.void;
  }).pipe(Effect.ignoreCause);
