'use client'

import { forwardRef } from 'react'
import { ChevronDown } from 'lucide-react'
import { cn } from '@/lib/cn'
import { fieldClasses } from './Input'

export interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  error?: boolean
  /** Fill the parent width (default). Set false for inline filter controls. */
  fullWidth?: boolean
}

// Native <select> styled to match Input, with a consistent chevron so it reads
// as the same control family across pages instead of the OS default arrow.
export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select(
  { error, fullWidth = true, className = '', style, children, ...props },
  ref
) {
  error = Boolean(error || (props['aria-invalid'] && props['aria-invalid'] !== 'false'))
  return (
    <span className={cn('relative', fullWidth ? 'block w-full' : 'inline-block w-fit shrink-0')}>
      <select
        ref={ref}
        aria-invalid={error || undefined}
        style={{ WebkitAppearance: 'none', appearance: 'none', ...style }}
        className={cn(fieldClasses(error), 'appearance-none pr-9', fullWidth && 'w-full', className)}
        {...props}
      >
        {children}
      </select>
      <ChevronDown
        className="pointer-events-none absolute right-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-500"
        aria-hidden="true"
      />
    </span>
  )
})
