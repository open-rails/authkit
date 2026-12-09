import { InformationCircleIcon } from "@hugeicons/core-free-icons"
import { HugeiconsIcon } from "@hugeicons/react"
import { cn } from "cn"
import {
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
  type ReactNode,
} from "react"

import type { UserDay, UserMetrics } from "../client/generated/wire.ts"
import { Card } from "../ui/card.tsx"
import { Popover, PopoverContent, PopoverTrigger } from "../ui/popover.tsx"
import { useAdmin } from "./context.ts"
import { useAdminMessages, type AdminMessageKey } from "./i18n.ts"
import { useLoad, type Loaded } from "./load.ts"
import { ErrorText, Section, Select, Table, Td, Th } from "./parts.tsx"
import { AdminRoot, type AdminProps } from "./root.tsx"

/**
 * The props of the overview's pieces on a host's own page: the admin
 * components' props without routing. Each piece reads `GET /admin/metrics/users`
 * with the signed-in person's credentials (`root:users:read`).
 */
export interface UsersOverviewProps extends Omit<
  AdminProps,
  "basePath" | "navigation" | "guard"
> {
  /** Canonical tenant group for a matching ForTenant handler at baseUrl. Omit for root/default. */
  tenantId?: string
}

export interface UsersOverviewChartProps extends UsersOverviewProps {
  /** The days the chart opens on; default 30. */
  days?: RangeDays
}

const RANGES = [7, 30, 90, 365] as const
type RangeDays = (typeof RANGES)[number]

const METRICS = ["active", "signed_in", "registered", "imported"] as const
type Metric = (typeof METRICS)[number]

const metricWords: Record<
  Metric,
  { label: AdminMessageKey; info: AdminMessageKey }
> = {
  active: { label: "overview.active", info: "overview.activeInfo" },
  signed_in: { label: "overview.signedIn", info: "overview.signedInInfo" },
  registered: { label: "overview.registered", info: "overview.registeredInfo" },
  imported: { label: "overview.imported", info: "overview.importedInfo" },
}

/**
 * Registrations and active users: headline tiles for today and a daily
 * chart over 7, 30, 90 or 365 days. Days are UTC dates.
 */
export function UsersOverview(props: UsersOverviewProps) {
  return (
    <AdminRoot {...props} basePath="/">
      <Overview />
    </AdminRoot>
  )
}

/** The overview's headline tiles: registrations today, DAU, MAU and stickiness. */
export function UsersOverviewTiles(props: UsersOverviewProps) {
  return (
    <AdminRoot {...props} basePath="/">
      <TilesAlone />
    </AdminRoot>
  )
}

function TilesAlone() {
  return <OverviewTiles metrics={useMetrics(30)} />
}

/** The overview's daily chart, with its range and figure pickers. */
export function UsersOverviewChart({
  days = 30,
  ...props
}: UsersOverviewChartProps) {
  return (
    <AdminRoot {...props} basePath="/">
      <ChartPanel initialDays={days} />
    </AdminRoot>
  )
}

// The overview inside an AdminRoot: one read serves the tiles and the chart.
export function Overview() {
  const [days, setDays] = useState<RangeDays>(30)
  const metrics = useMetrics(days)
  return (
    <div className="grid gap-6" data-authui="users-overview">
      <OverviewTiles metrics={metrics} />
      <ChartPanel metrics={metrics} days={days} onDays={setDays} />
    </div>
  )
}

// The days ending today, UTC: the server's today when to is left out.
function useMetrics(days: number, enabled = true): Loaded<UserMetrics> {
  const { client } = useAdmin()
  return useLoad(enabled ? `users-overview:${days}` : null, (signal) => {
    const from = new Date()
    from.setUTCDate(from.getUTCDate() - (days - 1))
    return client.userMetrics({ from: from.toISOString().slice(0, 10) }, signal)
  })
}

// The last loaded answer while a new one loads, so a range change keeps its frame.
function useShown(metrics: Loaded<UserMetrics>) {
  const [last, setLast] = useState<UserMetrics | undefined>(undefined)
  if (metrics.data && metrics.data !== last) setLast(metrics.data)
  return metrics.error ? undefined : (metrics.data ?? last)
}

function useNumbers() {
  const { language } = useAdmin()
  const format = (options: Intl.NumberFormatOptions) => {
    try {
      return new Intl.NumberFormat(language, options)
    } catch {
      return new Intl.NumberFormat(undefined, options)
    }
  }
  const whole = format({})
  const compact = format({ notation: "compact", maximumFractionDigits: 1 })
  const percent = format({ style: "percent", maximumFractionDigits: 1 })
  return {
    count: (n: number) => (n < 10000 ? whole : compact).format(n),
    whole: (n: number) => whole.format(n),
    percent: (n: number) => percent.format(n),
  }
}

function useDates() {
  const { language } = useAdmin()
  return (date: string, options: Intl.DateTimeFormatOptions) => {
    const d = new Date(`${date}T00:00:00Z`)
    const style = { ...options, timeZone: "UTC" }
    try {
      return d.toLocaleDateString(language, style)
    } catch {
      return d.toLocaleDateString(undefined, style)
    }
  }
}

// What a figure is, on hover, focus or a tap.
function Info({ label, children }: { label: string; children: ReactNode }) {
  const { t } = useAdminMessages()
  return (
    <Popover>
      <PopoverTrigger
        openOnHover
        delay={150}
        aria-label={t("overview.about", { figure: label })}
        className="mt-px flex size-4 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
        data-authui="figure-info"
      >
        <HugeiconsIcon icon={InformationCircleIcon} className="size-3.5" />
      </PopoverTrigger>
      <PopoverContent data-authui="figure-info-content">
        <p>{children}</p>
        <p className="mt-1.5 text-muted-foreground">{t("overview.utc")}</p>
      </PopoverContent>
    </Popover>
  )
}

function Tile({
  figure,
  label,
  info,
  value,
  detail,
}: {
  figure: string
  label: string
  info: string
  value: string | undefined
  detail?: string
}) {
  return (
    <Card size="sm" className="gap-1 px-4" data-figure={figure}>
      <div className="flex min-w-0 items-start gap-1">
        <span className="line-clamp-2 text-xs font-medium tracking-wider text-muted-foreground uppercase">
          {label}
        </span>
        <Info label={label}>{info}</Info>
      </div>
      {value === undefined ? (
        <div className="h-8 w-20 animate-pulse rounded-md bg-muted" />
      ) : (
        <div className="text-2xl font-semibold" data-figure-value>
          {value}
        </div>
      )}
      {detail && <div className="text-xs text-muted-foreground">{detail}</div>}
    </Card>
  )
}

function OverviewTiles({ metrics }: { metrics: Loaded<UserMetrics> }) {
  const { t } = useAdminMessages()
  const n = useNumbers()
  const shown = useShown(metrics)
  if (metrics.error)
    return <ErrorText error={metrics.error} onRetry={metrics.reload} />
  const today = shown?.days[shown.days.length - 1]
  const value = (f: (m: UserMetrics, d: UserDay) => string) =>
    shown && today ? f(shown, today) : undefined
  return (
    <div
      role="group"
      aria-label={t("overview.today")}
      className="grid grid-cols-2 gap-3 lg:grid-cols-4"
    >
      <Tile
        figure="registered"
        label={t("overview.registeredToday")}
        info={t("overview.registeredInfo")}
        value={value((_, d) => n.whole(d.registered))}
        detail={
          today && today.imported > 0
            ? t("overview.importedToday", { count: n.whole(today.imported) })
            : undefined
        }
      />
      <Tile
        figure="active"
        label={t("overview.activeToday")}
        info={t("overview.activeInfo")}
        value={value((_, d) => n.whole(d.active))}
      />
      <Tile
        figure="monthly_active"
        label={t("overview.monthlyActive")}
        info={t("overview.monthlyActiveInfo")}
        value={value((m) => n.whole(m.monthly_active))}
        detail={
          shown
            ? t("overview.weeklyActive", {
                count: n.whole(shown.weekly_active),
              })
            : undefined
        }
      />
      <Tile
        figure="stickiness"
        label={t("overview.stickiness")}
        info={t("overview.stickinessInfo")}
        value={value((m) => n.percent(m.stickiness))}
      />
    </div>
  )
}

// The chart's card: its own read, or the overview's.
function ChartPanel({
  metrics: given,
  days: givenDays,
  onDays,
  initialDays = 30,
}: {
  metrics?: Loaded<UserMetrics>
  days?: RangeDays
  onDays?: (days: RangeDays) => void
  initialDays?: RangeDays
}) {
  const { t } = useAdminMessages()
  const [ownDays, setOwnDays] = useState<RangeDays>(initialDays)
  const days = givenDays ?? ownDays
  const own = useMetrics(days, !given)
  const metrics = given ?? own
  const [metric, setMetric] = useState<Metric>("active")
  const [table, setTable] = useState(false)
  const shown = useShown(metrics)
  const rangeId = useId()
  const metricId = useId()
  const words = metricWords[metric]
  return (
    <Section
      title={
        <span className="flex items-start gap-1">
          {t(words.label)}
          <Info label={t(words.label)}>{t(words.info)}</Info>
        </span>
      }
      description={t("overview.perDay")}
      actions={
        <>
          <label htmlFor={rangeId} className="sr-only">
            {t("overview.range")}
          </label>
          <Select
            id={rangeId}
            value={days}
            onChange={(e) => {
              const next = Number(e.target.value) as RangeDays
              if (onDays) onDays(next)
              else setOwnDays(next)
            }}
          >
            {RANGES.map((d) => (
              <option key={d} value={d}>
                {t("overview.lastDays", { count: d })}
              </option>
            ))}
          </Select>
          <label htmlFor={metricId} className="sr-only">
            {t("overview.figure")}
          </label>
          <Select
            id={metricId}
            value={metric}
            onChange={(e) => setMetric(e.target.value as Metric)}
          >
            {METRICS.map((m) => (
              <option key={m} value={m}>
                {t(metricWords[m].label)}
              </option>
            ))}
          </Select>
        </>
      }
      data-authui="users-overview-chart"
    >
      {metrics.error ? (
        <div className="px-5 py-4 sm:px-6">
          <ErrorText error={metrics.error} onRetry={metrics.reload} />
        </div>
      ) : (
        <div
          className={cn(
            "grid gap-3 px-5 py-4 transition-opacity sm:px-6",
            metrics.loading && "opacity-50"
          )}
          aria-busy={metrics.loading || undefined}
        >
          {shown ? (
            <Columns days={shown.days} metric={metric} />
          ) : (
            <div className="h-56 animate-pulse rounded-md bg-muted" />
          )}
          {shown && (
            <button
              type="button"
              className="justify-self-start text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
              aria-expanded={table}
              onClick={() => setTable(!table)}
            >
              {t(table ? "overview.hideTable" : "overview.showTable")}
            </button>
          )}
          {shown && table && <DaysTable days={shown.days} />}
        </div>
      )}
    </Section>
  )
}

const HEIGHT = 200
const AXIS = 22
const GUTTER = 44

// Whole tick steps of 1, 2 or 5 times a power of ten, at most four above zero.
function ticks(max: number): number[] {
  if (max <= 0) return [0, 1]
  const raw = max / 4
  const power = 10 ** Math.max(0, Math.floor(Math.log10(raw)))
  const step =
    [1, 2, 5, 10].map((m) => m * power).find((s) => s >= raw) ?? 10 * power
  const out: number[] = []
  for (let v = 0; v < max + step; v += step) out.push(v)
  return out
}

// One column per day of a single figure; the hovered or focused day's
// figures in a tooltip; arrow keys move between days.
function Columns({ days, metric }: { days: UserDay[]; metric: Metric }) {
  const { t } = useAdminMessages()
  const n = useNumbers()
  const date = useDates()
  const box = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  const [at, setAt] = useState<number | null>(null)
  useLayoutEffect(() => {
    const el = box.current
    if (!el) return
    // A ResizeObserver reports the first size when it starts observing.
    const observer = new ResizeObserver(() => setWidth(el.clientWidth))
    observer.observe(el)
    return () => observer.disconnect()
  }, [])
  const values = days.map((d) => d[metric])
  const scale = ticks(Math.max(0, ...values))
  const top = scale[scale.length - 1]
  const plot = Math.max(0, width - GUTTER)
  const band = days.length ? plot / days.length : 0
  const bar = Math.max(1, Math.min(24, band - 2))
  // The top tick's label needs room above the plot.
  const y = (v: number) => HEIGHT - (v / top) * (HEIGHT - 8)
  const label = (i: number) =>
    date(days[i].date, { month: "short", day: "numeric" })
  const every = Math.max(
    1,
    Math.ceil(days.length / Math.max(1, Math.floor(plot / 72)))
  )
  const pick = (e: PointerEvent<SVGSVGElement>) => {
    const x = e.clientX - e.currentTarget.getBoundingClientRect().left - GUTTER
    const i = Math.floor(x / band)
    setAt(i >= 0 && i < days.length ? i : null)
  }
  const key = (e: KeyboardEvent<SVGSVGElement>) => {
    const last = days.length - 1
    const next =
      e.key === "ArrowLeft"
        ? Math.max(0, (at ?? last + 1) - 1)
        : e.key === "ArrowRight"
          ? Math.min(last, (at ?? -1) + 1)
          : e.key === "Home"
            ? 0
            : e.key === "End"
              ? last
              : null
    if (next === null) return
    e.preventDefault()
    setAt(next)
  }
  const day = at === null ? null : days[at]
  const name = t(metricWords[metric].label)
  return (
    <div ref={box} className="relative" data-authui="users-overview-columns">
      {width > 0 && days.length > 0 && (
        <svg
          width={width}
          height={HEIGHT + AXIS}
          role="img"
          tabIndex={0}
          aria-label={t("overview.chartLabel", {
            figure: name,
            from: date(days[0].date, { dateStyle: "medium" }),
            to: date(days[days.length - 1].date, { dateStyle: "medium" }),
          })}
          className="block overflow-visible outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          onPointerMove={pick}
          onPointerLeave={() => setAt(null)}
          onKeyDown={key}
          onBlur={() => setAt(null)}
        >
          {scale.map((v) => (
            <g key={v}>
              <line
                x1={GUTTER}
                x2={width}
                y1={y(v) + 0.5}
                y2={y(v) + 0.5}
                className="stroke-border"
                strokeWidth={1}
              />
              <text
                x={GUTTER - 8}
                y={y(v)}
                dy="0.32em"
                textAnchor="end"
                className="fill-muted-foreground text-[11px] tabular-nums"
              >
                {n.count(v)}
              </text>
            </g>
          ))}
          {days.map((d, i) => {
            const h = HEIGHT - y(d[metric])
            const x = GUTTER + i * band + (band - bar) / 2
            const r = Math.min(4, bar / 2, h)
            return (
              <g key={d.date} data-day={d.date}>
                {h > 0 && (
                  <path
                    d={`M${x},${HEIGHT} V${HEIGHT - h + r} Q${x},${HEIGHT - h} ${x + r},${HEIGHT - h} H${x + bar - r} Q${x + bar},${HEIGHT - h} ${x + bar},${HEIGHT - h + r} V${HEIGHT} Z`}
                    className={cn(
                      "fill-chart transition-opacity",
                      at !== null && at !== i && "opacity-60"
                    )}
                  />
                )}
                {i % every === 0 && (
                  <text
                    x={GUTTER + i * band + band / 2}
                    y={HEIGHT + 16}
                    textAnchor="middle"
                    className="fill-muted-foreground text-[11px]"
                  >
                    {label(i)}
                  </text>
                )}
              </g>
            )
          })}
        </svg>
      )}
      {day && at !== null && (
        <div
          role="status"
          className="pointer-events-none absolute top-0 z-10 grid min-w-40 gap-1 rounded-md border bg-popover p-2.5 text-xs text-popover-foreground shadow-md"
          style={
            GUTTER + at * band + band / 2 > width / 2
              ? { right: width - (GUTTER + at * band) + 8 }
              : { left: GUTTER + (at + 1) * band + 8 }
          }
          data-authui="users-overview-tooltip"
        >
          <div className="font-medium">
            {date(day.date, { dateStyle: "medium" })}
          </div>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
            {METRICS.map((m) => (
              <div key={m} className="contents" data-figure={m}>
                <dd className="text-right font-semibold tabular-nums">
                  {n.whole(day[m])}
                </dd>
                <dt className="text-muted-foreground">
                  {t(metricWords[m].label)}
                </dt>
              </div>
            ))}
          </dl>
        </div>
      )}
    </div>
  )
}

// Every figure of every day, newest first: the chart's values without hovering.
function DaysTable({ days }: { days: UserDay[] }) {
  const { t } = useAdminMessages()
  const n = useNumbers()
  const date = useDates()
  return (
    <Table
      className="[&_td]:px-2 [&_th]:px-2"
      data-authui="users-overview-table"
    >
      <thead>
        <tr>
          <Th>{t("overview.date")}</Th>
          {METRICS.map((m) => (
            <Th key={m} className="text-right">
              {t(metricWords[m].label)}
            </Th>
          ))}
        </tr>
      </thead>
      <tbody>
        {[...days].reverse().map((d) => (
          <tr key={d.date} data-day={d.date}>
            <Td className="whitespace-nowrap">
              {date(d.date, { dateStyle: "medium" })}
            </Td>
            {METRICS.map((m) => (
              <Td key={m} className="text-right tabular-nums">
                {n.whole(d[m])}
              </Td>
            ))}
          </tr>
        ))}
      </tbody>
    </Table>
  )
}
