'use client'

import { forwardRef } from 'react'
import { cn } from '@/lib/cn'
import { fieldClasses } from './Input'

export interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  error?: boolean
  /** Monospace + preserved whitespace, for JSON / payload editing. */
  mono?: boolean
  /** Fill the parent width (default). */
  fullWidth?: boolean
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(function Textarea(
  { error, mono, fullWidth = true, className = '', rows = 4, ...props },
  ref
) {
  const invalid = Boolean(error || (props['aria-invalid'] && props['aria-invalid'] !== 'false'))
  return (
    <textarea
      ref={ref}
      rows={rows}
      aria-invalid={invalid || undefined}
      className={cn(fieldClasses(invalid), fullWidth && 'w-full', mono && 'font-mono text-xs leading-relaxed', className)}
      {...props}
    />
  )
})
