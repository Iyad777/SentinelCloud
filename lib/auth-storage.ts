let memoryToken: string | null = null;
let persistentStorageAvailable = true;

export function getAuthToken(): string | null {
  if (typeof window === 'undefined') return null;

  try {
    const token = window.localStorage.getItem('sentinel_token');
    if (token) memoryToken = token;
    return token || memoryToken;
  } catch {
    persistentStorageAvailable = false;
    return memoryToken;
  }
}

export function storeAuthSession(token: string, user: object): boolean {
  memoryToken = token;

  try {
    window.localStorage.setItem('sentinel_token', token);
    window.localStorage.setItem('sentinel_user', JSON.stringify(user));
    persistentStorageAvailable = true;
    return true;
  } catch {
    persistentStorageAvailable = false;
    return false;
  }
}

export function isAuthStoragePersistent(): boolean {
  return persistentStorageAvailable;
}

export function clearAuthSession(): void {
  memoryToken = null;

  try {
    window.localStorage.removeItem('sentinel_token');
    window.localStorage.removeItem('sentinel_user');
  } catch {
    persistentStorageAvailable = false;
  }
}
