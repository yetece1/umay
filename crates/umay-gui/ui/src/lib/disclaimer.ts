// The experimental-version notice shown once per device.

/**
 * Version of the notice's text. Raise it when the text changes materially:
 * every device then shows the notice again until it is acknowledged.
 */
export const DISCLAIMER_VERSION = 1;

/** True while this device has not acknowledged the current notice. */
export function needsDisclaimer(ack: number): boolean {
  return ack < DISCLAIMER_VERSION;
}
