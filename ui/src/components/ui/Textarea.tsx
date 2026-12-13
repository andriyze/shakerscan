'use client'

import { forwardRef } from 'react'
import { cn } from '@/lib/cn'
import { fieldClasses, isAriaInvalid } from './Input'

export interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  error?: boolean
  /** Monospace + preserved whitespace, for JSON / payload editing. */
  mono?: boolean
  /** Fill the parent width (default). */
  fullWidth?: boolean
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(function Textarea(
  { error, mono, fullWidth = true, className = '', rows = 4, 'aria-invalid': ariaInvalid, ...props },
  ref
) {
  const invalid = Boolean(error || isAriaInvalid(ariaInvalid))
  return (
    <textarea
      ref={ref}
      rows={rows}
      {...props}
      aria-invalid={invalid || undefined}
      className={cn(fieldClasses(invalid), fullWidth && 'w-full', mono && 'font-mono text-xs leading-relaxed', className)}
    />
  )
})
