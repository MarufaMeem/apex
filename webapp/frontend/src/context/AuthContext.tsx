import { createContext, useContext, useState } from 'react'
import type { User } from '@/types'

interface AuthContextValue {
  user: User | null
  token: string | null
  isAuthenticated: boolean
  login: (user: User, token: string) => void
  logout: () => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(() => {
    const stored = localStorage.getItem('acso-user')
    return stored ? (JSON.parse(stored) as User) : null
  })
  const [token, setToken] = useState<string | null>(
    () => localStorage.getItem('acso-token')
  )

  const login = (u: User, t: string) => {
    setUser(u)
    setToken(t)
    localStorage.setItem('acso-user', JSON.stringify(u))
    localStorage.setItem('acso-token', t)
  }

  const logout = () => {
    setUser(null)
    setToken(null)
    localStorage.removeItem('acso-user')
    localStorage.removeItem('acso-token')
  }

  return (
    <AuthContext.Provider value={{ user, token, isAuthenticated: !!user, login, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
