// Facts about the page URL the popup is acting on.

export type PageInfo = {
  url: string;
  origin: string;
  host: string;
  https: boolean;
  punycode: boolean;
  fillable: boolean;
};

export function pageInfo(url: string): PageInfo | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const fillable = u.protocol === "http:" || u.protocol === "https:";
  return {
    url,
    origin: u.origin,
    host: u.hostname,
    https: u.protocol === "https:",
    punycode: u.hostname.split(".").some((l) => l.toLowerCase().startsWith("xn--")),
    fillable,
  };
}
