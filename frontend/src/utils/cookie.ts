export default function (name: string) {
  const re = new RegExp(
    "(?:(?:^|.*;\\s*)" + name + "\\s*\\=\\s*([^;]*).*$)|^.*$"
  );
  return document.cookie.replace(re, "$1");
}

// authCookie returns the cookie that the token is sent with where no header can
// be set, like in downloads. Unless it is marked as secure, a browser that got
// it over HTTPS also sends it over a plain HTTP connection to the same host.
export function authCookie(token: string, protocol: string) {
  const secure = protocol === "https:" ? " Secure;" : "";
  return `auth=${token}; Path=/; SameSite=Strict;${secure}`;
}
