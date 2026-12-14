import { expect, type ConsoleMessage, type Locator, type Page } from '@playwright/test'

function isInsecureOriginCoopWarning(message: string, responseUrl: string): boolean {
  let origin: URL
  try {
    origin = new URL(responseUrl)
  } catch {
    return false
  }
  return origin.protocol === 'http:'
    && !['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname)
    && message.startsWith('The Cross-Origin-Opener-Policy header has been ignored, because the URL\'s origin was untrustworthy.')
    && message.includes('Please deliver the response using the HTTPS protocol.')
}


export async function visitAndAuditPage(page: Page, route: string, settleMs = 300) {
  const pageErrors: string[] = []
  const consoleErrors: string[] = []
  const onPageError = (error: Error) => pageErrors.push(error.message)
  const onConsole = (message: ConsoleMessage) => {
    if (message.type() === 'error') consoleErrors.push(message.text())
  }
  page.on('pageerror', onPageError)
  page.on('console', onConsole)

  try {
    const response = await page.goto(route, { waitUntil: 'domcontentloaded' })
    await page.waitForTimeout(settleMs)

    expect(response, `no document response for ${route}`).not.toBeNull()
    expect(response?.status(), `HTTP status for ${route}`).toBeLessThan(500)
    await expect(page.locator('main')).toHaveCount(1)
    await expect(page.locator('body')).not.toContainText('Application error')
    await expect(page.locator('body')).not.toContainText('Internal Server Error')
    expect(pageErrors, `page exceptions on ${route}`).toEqual([])
    // Chromium reports this browser-owned warning for an HTTP LAN origin. The
    // header remains present for HTTPS deployments; every other error is fatal.
    const unexpectedConsoleErrors = consoleErrors.filter((message) =>
      !isInsecureOriginCoopWarning(message, response?.url() || ''),
    )
    expect(unexpectedConsoleErrors, `console errors on ${route}`).toEqual([])
    const layout = await page.evaluate(() => ({
      clientWidth: document.documentElement.clientWidth,
      scrollWidth: document.documentElement.scrollWidth,
      unnamed: [...document.querySelectorAll('button,input,select,textarea,a[href],summary')]
        .filter((control) => {
          const element = control as HTMLElement
          if (!(element.offsetWidth || element.offsetHeight || element.getClientRects().length)) return false
          if (control instanceof HTMLInputElement && control.type === 'hidden') return false
          const id = element.id
          const explicitLabel = id ? document.querySelector(`label[for="${CSS.escape(id)}"]`) : null
          const labelledBy = element.getAttribute('aria-labelledby')
          const labelledText = labelledBy
            ? labelledBy.split(/\s+/).map((labelId) => document.getElementById(labelId)?.textContent || '').join(' ')
            : ''
          const inputValue = control instanceof HTMLInputElement && ['button', 'submit', 'reset'].includes(control.type)
            ? control.value
            : ''
          const imageAlt = [...element.querySelectorAll('img[alt]')]
            .map((image) => image.getAttribute('alt') || '')
            .join(' ')
          const name = element.getAttribute('aria-label')
            || labelledText
            || explicitLabel?.textContent
            || element.closest('label')?.textContent
            || element.getAttribute('title')
            || inputValue
            || element.textContent
            || imageAlt
          return !name?.trim()
        })
        .map((control) => control.outerHTML.slice(0, 180)),
    }))
    expect(layout.scrollWidth, `horizontal page overflow on ${route}`).toBeLessThanOrEqual(layout.clientWidth)
    expect(layout.unnamed, `visible unnamed controls on ${route}`).toEqual([])
  } finally {
    page.off('pageerror', onPageError)
    page.off('console', onConsole)
  }
}

export interface DialogAuditOptions {
  /** Assert that the modal body does not vertically overflow at the current viewport. */
  noVerticalOverflow?: boolean
  /** Require at least one visibly red invalid control inside the dialog. */
  expectInvalidControls?: number
}

/**
 * Automated geometry + computed-style contract audit for open dialogs.
 * Catches viewport clipping, horizontal overflow, silently clipped modal bodies
 * (missing scroll cue), and broken aria-invalid error borders across every modal.
 */
export async function auditDialog(page: Page, dialog: Locator, options: DialogAuditOptions = {}) {
  await expect(dialog).toBeVisible()
  // The validation message appears before transition-colors reaches its final border color.
  await dialog.locator('[aria-invalid="true"]').evaluateAll(async controls => {
    const borders = controls.flatMap(control => control.getAnimations()).filter(
      animation => animation instanceof CSSTransition && animation.transitionProperty === 'border-top-color',
    )
    await Promise.allSettled(borders.map(animation => animation.finished))
  })
  const report = await dialog.evaluate((el) => {
    const rect = el.getBoundingClientRect()
    const viewport = { width: window.innerWidth, height: window.innerHeight }
    const body = el.querySelector<HTMLElement>('[data-modal-body="true"]')
    const bodyMetrics = body
      ? {
          clientWidth: body.clientWidth,
          scrollWidth: body.scrollWidth,
          clientHeight: body.clientHeight,
          scrollHeight: body.scrollHeight,
          scrollTop: body.scrollTop,
          overflowBottom: body.getAttribute('data-overflow-bottom'),
        }
      : null
    const cue = el.querySelector<HTMLElement>('[data-modal-scroll-cue="true"]')
    const cueRect = cue ? cue.getBoundingClientRect() : null
    const cueVisible = Boolean(
      cue && cueRect && cueRect.width > 0 && cueRect.height > 0 && cueRect.bottom <= rect.bottom + 1,
    )

    // Resolve any CSS Color 4 syntax (rgb, oklch, color-mix) to [r, g, b, a].
    const canvas = document.createElement('canvas')
    canvas.width = 1
    canvas.height = 1
    const ctx = canvas.getContext('2d')
    const toRgba = (color: string): [number, number, number, number] => {
      if (!ctx) return [0, 0, 0, 0]
      ctx.clearRect(0, 0, 1, 1)
      ctx.fillStyle = color
      ctx.fillRect(0, 0, 1, 1)
      const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data
      return [r, g, b, a]
    }

    const invalidControls = [...el.querySelectorAll<HTMLElement>('[aria-invalid="true"]')]
      .filter((node) => {
        const box = node.getBoundingClientRect()
        return box.width > 0 && box.height > 0
      })
      .map((node) => {
        const style = getComputedStyle(node)
        const [r, g, b, a] = toRgba(style.borderTopColor)
        return {
          tag: node.tagName.toLowerCase(),
          id: node.id || null,
          borderColor: style.borderTopColor,
          rgba: [r, g, b, a],
          isRed: a > 0 && r >= 140 && r > g * 1.4 && r > b * 1.4,
        }
      })

    return {
      rect: { top: rect.top, left: rect.left, bottom: rect.bottom, right: rect.right },
      viewport,
      bodyMetrics,
      cueVisible,
      invalidControls,
    }
  })

  expect(report.rect.top, 'dialog top clipped above viewport').toBeGreaterThanOrEqual(-1)
  expect(report.rect.left, 'dialog left clipped outside viewport').toBeGreaterThanOrEqual(-1)
  expect(report.rect.bottom, 'dialog bottom clipped below viewport').toBeLessThanOrEqual(report.viewport.height + 1)
  expect(report.rect.right, 'dialog right clipped outside viewport').toBeLessThanOrEqual(report.viewport.width + 1)

  if (report.bodyMetrics) {
    expect(
      report.bodyMetrics.scrollWidth,
      'horizontal overflow inside modal body',
    ).toBeLessThanOrEqual(report.bodyMetrics.clientWidth + 1)

    const overflowsBottom =
      report.bodyMetrics.scrollHeight - report.bodyMetrics.clientHeight > 4
      && report.bodyMetrics.scrollTop + report.bodyMetrics.clientHeight < report.bodyMetrics.scrollHeight - 4

    if (options.noVerticalOverflow) {
      expect(
        report.bodyMetrics.scrollHeight,
        'modal body unexpectedly overflows vertically',
      ).toBeLessThanOrEqual(report.bodyMetrics.clientHeight + 4)
    } else if (overflowsBottom) {
      expect(report.cueVisible, 'overflowing modal body must render visible scroll cue').toBe(true)
    }
  }

  for (const control of report.invalidControls) {
    expect(
      control.isRed,
      `aria-invalid control <${control.tag}#${control.id}> must render a red border (got ${control.borderColor} -> rgba(${control.rgba.join(',')}))`,
    ).toBe(true)
  }
  if (options.expectInvalidControls !== undefined) {
    expect(report.invalidControls.length).toBeGreaterThanOrEqual(options.expectInvalidControls)
  }
}
