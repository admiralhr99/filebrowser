import { describe, it, expect } from "vitest";
import { authCookie } from "../cookie";

describe("authCookie", () => {
  it("is only sent over HTTPS if it was set over HTTPS", () => {
    expect(authCookie("a.b.c", "https:")).toBe(
      "auth=a.b.c; Path=/; SameSite=Strict; Secure;"
    );
  });

  it("works without HTTPS", () => {
    expect(authCookie("a.b.c", "http:")).toBe(
      "auth=a.b.c; Path=/; SameSite=Strict;"
    );
  });
});
