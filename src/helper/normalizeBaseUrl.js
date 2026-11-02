export const normalizeBaseUrl = (inputUrl) => {
  try {
    if (!inputUrl?.trim()) return null;

    let value = inputUrl.trim();

    if (!/^https?:\/\//i.test(value)) {
      value = `https://${value}`;
    }

    const parsedUrl = new URL(value);

    return parsedUrl.hostname
      .toLowerCase()
      .replace(/^www\./, "");

  } catch (error) {
    return null;
  }
};