import { NextResponse } from 'next/server'

export const dynamic = 'force-dynamic'

const headers = { 'Cache-Control': 'no-store' }

export async function GET() {
  const secret = (process.env.MODEL_INTAKE_LOCAL_SESSION_SECRET || '').trim()
  if (secret.length < 32) return NextResponse.json({ available: false }, { headers })

  try {
    const response = await fetch('http://api:8080/policy-profiles/operator-session', {
      headers: { 'X-Shakerscan-Local-Session-Secret': secret },
      cache: 'no-store',
    })
    return NextResponse.json(await response.json(), { status: response.status, headers })
  } catch {
    return NextResponse.json({ available: false }, { status: 503, headers })
  }
}
