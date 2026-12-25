/** Windows reports synthetic POSIX mode bits. Access there is governed by the profile ACL. */
export function privateMode(mode: number, platform: NodeJS.Platform = process.platform): boolean {
  return platform === 'win32' || (mode & 0o077) === 0
}
