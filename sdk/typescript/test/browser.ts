import { vi } from 'vitest'

export class FakeStorage implements Storage {
  private items = new Map<string, string>()

  get length(): number {
    return this.items.size
  }

  clear(): void {
    this.items.clear()
  }

  getItem(key: string): string | null {
    return this.items.get(key) ?? null
  }

  key(index: number): string | null {
    return [...this.items.keys()][index] ?? null
  }

  removeItem(key: string): void {
    this.items.delete(key)
  }

  setItem(key: string, value: string): void {
    this.items.set(key, value)
  }
}

export function stubBrowser(href = 'https://app.example.com/') {
  const sessionStorage = new FakeStorage()
  const location = { href, assign: vi.fn<(url: string) => void>() }

  vi.stubGlobal('sessionStorage', sessionStorage)
  vi.stubGlobal('location', location)

  return { sessionStorage, location }
}
