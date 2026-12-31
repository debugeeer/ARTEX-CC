import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Link, MemoryRouter, useLocation } from 'react-router-dom'
import { Toaster } from '../../components/ui/sonner'
import type { SSEEvent } from '../useSSE'

let send: (type: string) => void

vi.mock('../useSSE', () => ({
  useSSE: (_url: string, onEvent: (e: SSEEvent) => void) => {
    send = type => act(() => onEvent({ type, data: { id: 'a1' } }))
  },
}))
const getApprovalCount = vi.hoisted(() => vi.fn<() => Promise<number>>())
vi.mock('../../lib/api/intercept', () => ({ getApprovalCount }))

const { useSSERefresh } = await import('../useSSERefresh')

const title = 'A tool call is waiting for your approval'

function Layout() {
  useSSERefresh()
  const { pathname, search } = useLocation()
  return (
    <>
      <p data-testid="at">{pathname + search}</p>
      {['/', '/findings', '/chat', '/intercept'].map(to => <Link key={to} to={to}>{to}</Link>)}
      <Toaster />
    </>
  )
}

function open(path: string) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={[path]}>
        <Layout />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const go = (to: string) => userEvent.click(screen.getByRole('link', { name: to }))
const gone = () => waitFor(() => expect(screen.queryByText(title)).not.toBeInTheDocument())
const settle = () => act(() => new Promise<void>(resolve => setTimeout(resolve, 300)))

beforeEach(() => {
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }))
  getApprovalCount.mockResolvedValue(1)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

it('shows on a page opened while a call waits, until none does', async () => {
  open('/findings')
  expect(await screen.findByText(title)).toBeInTheDocument()
  expect(screen.getAllByRole('button').map(b => b.textContent)).toEqual(['View', 'Dismiss'])
  expect(document.body).toHaveFocus()
  getApprovalCount.mockResolvedValue(0)
  send('approval_closed')
  await gone()
})

it('lets the keyboard through, and gives the focus back when it goes', async () => {
  open('/findings')
  await screen.findByText(title)
  const last = screen.getByRole('link', { name: '/intercept' })
  act(() => last.focus())
  await userEvent.tab()
  await userEvent.tab()
  expect(screen.getByRole('button', { name: 'View' })).toHaveFocus()
  await userEvent.tab()
  expect(screen.getByRole('button', { name: 'Dismiss' })).toHaveFocus()
  await userEvent.tab()
  expect(document.activeElement?.closest('[data-sonner-toaster]') ?? null).toBeNull()

  act(() => last.focus())
  await userEvent.tab()
  await userEvent.tab()
  await userEvent.tab()
  await userEvent.keyboard('{Enter}')
  await gone()
  expect(last).toHaveFocus()
})

it('leads to the approvals, and comes back if the call still waits', async () => {
  open('/findings')
  await userEvent.click(await screen.findByRole('button', { name: 'View' }))
  expect(screen.getByTestId('at')).toHaveTextContent('/intercept?tab=approvals')
  await gone()
  await go('/')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it('stays dismissed for the same calls and shows again for a new one', async () => {
  getApprovalCount.mockResolvedValue(2)
  open('/findings')
  await userEvent.click(await screen.findByRole('button', { name: 'Dismiss' }))
  await gone()
  for (const to of ['/', '/chat', '/findings']) await go(to)
  getApprovalCount.mockResolvedValue(1)
  send('approval_closed')
  await settle()
  expect(screen.queryByText(title)).not.toBeInTheDocument()

  // One decided, one new: the count alone does not show it.
  send('approval_requested')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it('shows again when the count rises without an event', async () => {
  open('/findings')
  await userEvent.click(await screen.findByRole('button', { name: 'Dismiss' }))
  await gone()
  getApprovalCount.mockResolvedValue(2)
  send('approval_closed')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it.each(['/chat', '/intercept'])('leaves it to the page that shows the call: %s', async path => {
  open(path)
  await settle()
  expect(screen.queryByText(title)).not.toBeInTheDocument()
  await go('/findings')
  expect(await screen.findByText(title)).toBeInTheDocument()
})

it('does not greet visitors of the demo, where a call always waits', async () => {
  vi.stubEnv('MODE', 'demo')
  open('/findings')
  await settle()
  expect(getApprovalCount).toHaveBeenCalled()
  expect(screen.queryByText(title)).not.toBeInTheDocument()
})
