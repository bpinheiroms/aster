import { Routes, Route } from 'react-router-dom'
import Sidebar from './components/Sidebar'
import Home from './pages/Home'
import Scan from './pages/Scan'

export default function App() {
  return (
    <div className="min-h-screen bg-bg flex">
      <Sidebar />
      <main className="flex-1 min-w-0 overflow-y-auto h-screen">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/scans/:id" element={<Scan />} />
        </Routes>
      </main>
    </div>
  )
}
