import { startTransition, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { TriangleAlert } from 'lucide-react'
import { useLocation, useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { Button } from '../components/ui/button'
import { approvalCount } from './useNavBadges'

const BUTTON = 'h-11 flex-1 active:opacity-70 motion-reduce:active:not-aria-[haspopup]:translate-y-0'

// Gives the focus back to the page when the toast goes while a keyboard user is in it.
function useFocusReturn() {
  const ref = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    const li = ref.current?.closest('li')
    let before = document.activeElement
    const track = () => {
      if (!document.activeElement?.closest('[data-sonner-toaster]')) before = document.activeElement
    }
    document.addEventListener('focusin', track)
    return () => {
      document.removeEventListener('focusin', track)
      if (li?.querySelector(':focus-visible') && before instanceof HTMLElement) before.focus({ preventScroll: true })
    }
  }, [])
  return ref
}

function ApprovalToast({ onView, onDismiss }: { onView: () => void; onDismiss: () => void }) {
  const navigate = useNavigate()
  const ref = useFocusReturn()
  return (
    // Sonner would send the focus back into this toast each time Tab leaves it.
    <div ref={ref} onFocus={e => e.stopPropagation()}>
      <div className="flex gap-3">
        <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-amber-700 dark:text-amber-400" />
        <div className="text-sm">
          <p className="font-medium">A tool call is waiting for your approval</p>
          <p className="text-muted-foreground">It is denied if nobody decides in time.</p>
        </div>
      </div>
      <div className="mt-3 flex gap-2">
        <Button
          className={BUTTON}
          onClick={() => {
            onView()
            navigate('/intercept?tab=approvals')
          }}
        >
          View
        </Button>
        <Button variant="outline" className={BUTTON} onClick={onDismiss}>
          Dismiss
        </Button>
      </div>
    </div>
  )
}

// Shows one toast while calls wait for approval. The function returned undoes
// a dismissal, for a call that came after it.
export function useApprovalToast(): () => void {
  const { pathname } = useLocation()
  const { data: count = 0 } = useQuery(approvalCount)
  const [dismissed, setDismissed] = useState(false)
  const last = useRef(0)

  useEffect(() => {
    if (count > last.current) setDismissed(false)
    last.current = count
  }, [count])

  const show =
    count > 0 && !dismissed && pathname !== '/chat' && pathname !== '/intercept' && import.meta.env.MODE !== 'demo'

  useEffect(() => {
    if (!show) return
    const id = toast.custom(
      id => (
        <ApprovalToast
          onView={() => toast.dismiss(id)}
          onDismiss={() => {
            toast.dismiss(id)
            // The whole layout renders again, which must not hold up the exit.
            startTransition(() => setDismissed(true))
          }}
        />
      ),
      {
        duration: Infinity,
        dismissible: false,
        className: 'approval-toast w-full rounded-lg border bg-popover p-4 text-popover-foreground shadow-lg',
      },
    )
    return () => {
      toast.dismiss(id)
    }
  }, [show])

  return useCallback(() => setDismissed(false), [])
}
