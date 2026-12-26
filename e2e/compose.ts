import { execFileSync } from "node:child_process";

export const compose = (...args: string[]) => {
	execFileSync("docker", ["compose", ...args], {
		cwd: import.meta.dirname,
		stdio: "inherit",
	});
};
