const IV_LENGTH = 12;

// The session token is long and random, so it needs no salt or slow derivation.
// The purpose stops encrypted values from being swapped with each other.
const deriveKey = async (
	sessionToken: string,
	purpose: string,
): Promise<CryptoKey> => {
	const encoder = new TextEncoder();
	return crypto.subtle.deriveKey(
		{
			name: "HKDF",
			hash: "SHA-256",
			salt: new Uint8Array(),
			info: encoder.encode(purpose),
		},
		await crypto.subtle.importKey(
			"raw",
			encoder.encode(sessionToken),
			"HKDF",
			false,
			["deriveKey"],
		),
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
};

export const encrypt = async (
	plaintext: string,
	sessionToken: string,
	purpose: string,
): Promise<Uint8Array<ArrayBuffer>> => {
	const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
	const ciphertext = await crypto.subtle.encrypt(
		{ name: "AES-GCM", iv },
		await deriveKey(sessionToken, purpose),
		new TextEncoder().encode(plaintext),
	);

	const data = new Uint8Array(IV_LENGTH + ciphertext.byteLength);
	data.set(iv);
	data.set(new Uint8Array(ciphertext), IV_LENGTH);
	return data;
};

export const decrypt = async (
	data: Uint8Array<ArrayBuffer>,
	sessionToken: string,
	purpose: string,
): Promise<string> =>
	new TextDecoder().decode(
		await crypto.subtle.decrypt(
			{ name: "AES-GCM", iv: data.subarray(0, IV_LENGTH) },
			await deriveKey(sessionToken, purpose),
			data.subarray(IV_LENGTH),
		),
	);
