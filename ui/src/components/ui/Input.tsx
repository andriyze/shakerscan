'use client'

import { forwardRef } from 'react'
import { cn } from '@/lib/cn'

// Shared field styling — single source of truth for text inputs, selects,
// textareas, and combobox triggers so every form control shares one background,
// border, focus ring, and CSS-native aria-invalid error highlight.
export const FIELD_BASE =
  'rounded-lg border bg-gray-800 px-3 py-2 text-sm text-white placeholder-gray-500 ' +
  'transition-colors focus:outline-hidden focus:ring-2 focus:ring-blue-500/60 focus:border-blue-500 ' +
  'aria-[invalid=true]:border-red-500/80 aria-[invalid=true]:ring-1 aria-[invalid=true]:ring-red-500/40 ' +
  'aria-[invalid=true]:focus:border-red-400 aria-[invalid=true]:focus:ring-red-500/50 ' +
  'disabled:cursor-not-allowed disabled:opacity-50'

export function isAriaInvalid(value: React.AriaAttributes['aria-invalid']): boolean {
  return Boolean(value && value !== 'false')
}

// Width-agnostic (no w-full) so inline filters can size to content. Bare
// <Input>/<Select>/<Textarea> default to full width; raw consumers add w-full.
export function fieldClasses(error?: boolean): string {
  return cn(
    FIELD_BASE,
    error
      ? 'border-red-500/80 ring-1 ring-red-500/40 focus:border-red-400 focus:ring-red-500/50'
      : 'border-gray-700',
  )
}

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  error?: boolean
  /** Fill the parent width (default). Set false for inline filter controls. */
  fullWidth?: boolean
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { error, fullWidth = true, className = '', 'aria-invalid': ariaInvalid, ...props },
  ref
) {
  const invalid = Boolean(error || isAriaInvalid(ariaInvalid))
  return (
    <input
      ref={ref}
      {...props}
      aria-invalid={invalid || undefined}
      className={cn(fieldClasses(invalid), fullWidth && 'w-full', className)}
    />
  )
})
