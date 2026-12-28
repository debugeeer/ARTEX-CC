import { inOrder, visibleText } from '../lib/call-text'
import { cn } from '../lib/utils'

export function ApprovalMentions({ hosts, sentTo }: { hosts?: string[]; sentTo?: string[] }) {
  if (!hosts?.length) return null
  return (
    <p className={cn('text-xs whitespace-normal [overflow-wrap:anywhere]', inOrder)}>
      The text this call sends to {visibleText(sentTo?.length ? sentTo.join(', ') : 'its target')} names{' '}
      <span className="font-medium">{visibleText(hosts.join(', '))}</span>, outside the scope. The command does not connect there, but the target may.
    </p>
  )
}
