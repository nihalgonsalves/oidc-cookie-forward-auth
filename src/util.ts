import { stdSerializers } from "pino";

export const generateSessionToken = (): string =>
	crypto
		.getRandomValues(new Uint8Array(20))
		.toBase64({ alphabet: "base64url", omitPadding: true });

// If a host has multiple addresses, fetch fails with an AggregateError without a
// message as a nested cause. Pino only includes the inner errors of a top-level
// one, so the reason would be missing from the logs.
export const serializeError = (err: Error) => {
	const serialized = stdSerializers.err(err);

	let { cause } = err;
	while (cause instanceof Error && !(cause instanceof AggregateError)) {
		({ cause } = cause);
	}

	return cause instanceof AggregateError
		? {
				...serialized,
				aggregateErrors: cause.errors.map((inner: Error) =>
					stdSerializers.err(inner),
				),
			}
		: serialized;
};
