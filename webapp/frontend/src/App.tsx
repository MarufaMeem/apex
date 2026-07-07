import { useEffect } from 'react'
import { useAuth } from '@/context/AuthContext'
import { ResearchDemo } from '@/pages/ResearchDemo'

const DEMO_USER = {
  id: 'usr-001',
  email: 'demo@acso.research',
  display_name: 'Research Demo',
  role: 'admin' as const,
  status: 'active',
}
const DEMO_TOKEN = 'research-demo-token'

export default function App() {
  const { isAuthenticated, login } = useAuth()

  useEffect(() => {
    if (!isAuthenticated) login(DEMO_USER, DEMO_TOKEN)
  }, [isAuthenticated, login])

  if (!isAuthenticated) return null
  return <ResearchDemo />
}
