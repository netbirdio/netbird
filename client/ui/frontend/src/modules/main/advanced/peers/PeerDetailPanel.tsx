import {
    type ComponentType,
    Fragment,
    type KeyboardEvent as ReactKeyboardEvent,
    type ReactNode,
    useCallback,
    useEffect,
    useRef,
    useState,
} from "react";
import { useTranslation } from "react-i18next";
import { AnimatePresence, motion, type Transition } from "framer-motion";
import * as Popover from "@radix-ui/react-popover";
import * as ScrollArea from "@radix-ui/react-scroll-area";
import {
    ArrowDownIcon,
    ArrowLeftIcon,
    ArrowUpDownIcon,
    ArrowUpIcon,
    Check as CheckIcon,
    ChevronDownIcon,
    ChevronsLeftRightEllipsisIcon,
    ClipboardIcon,
    ClockIcon,
    Copy as CopyIcon,
    FileIcon,
    GaugeIcon,
    HandshakeIcon,
    KeyRoundIcon,
    Layers3Icon,
    type LucideProps,
    MapPinIcon,
    MonitorIcon,
    Radio,
    RefreshCwIcon,
    UploadIcon,
    WaypointsIcon,
} from "lucide-react";
import { FileDrop } from "@bindings/services";
import type { PeerStatus } from "@bindings/services/models.js";
import { Button } from "@/components/buttons/Button";
import { ClipboardEditor } from "@/components/ClipboardEditor";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuTrigger,
} from "@/components/DropdownMenu";
import { useNavSection } from "@/contexts/NavSectionContext";
import { formatErrorMessage } from "@/lib/errors";
import { cn } from "@/lib/cn";
import { CopyToClipboard } from "@/components/CopyToClipboard";
import { Tooltip } from "@/components/Tooltip";
import { TruncatedText } from "@/components/TruncatedText";
import { formatBytes, formatRelative, latencyColor, shortenDns } from "@/lib/formatters";
import { useStatus } from "@/contexts/StatusContext";
import { usePeerDetail } from "@/contexts/PeerDetailContext";
import { useFocusVisible } from "@/hooks/useFocusVisible";
import { peerStatusLabelKey } from "./Peers";
import { useDirection } from "@/hooks/useDirection";
import { SecretToggle } from "@/modules/main/advanced/files/SecretToggle";

const DEFAULT_TRANSITION: Transition = {
    duration: 0.32,
    ease: [0.32, 0.72, 0, 1],
};

const DASH = "-";

const dotClass = (connStatus: string): string => {
    switch (connStatus) {
        case "Connected":
            return "bg-green-500 dark:bg-green-400";
        case "Connecting":
            return "bg-yellow-500 animate-pulse-slow dark:bg-yellow-300";
        default:
            return "bg-nb-gray-500";
    }
};

type Props = {
    transition?: Transition;
};

export const PeerDetailPanel = ({ transition = DEFAULT_TRANSITION }: Props) => {
    const { t } = useTranslation();
    const { selected, setSelected } = usePeerDetail();
    const { status, refresh } = useStatus();
    const dir = useDirection();
    const offscreenX = dir === "rtl" ? "-100%" : "100%";

    useEffect(() => {
        if (!selected) return;
        const peers = status?.peers ?? [];
        const fresh = peers.find((p) => p.pubKey === selected.pubKey);
        if (!fresh) {
            setSelected(null);
            return;
        }
        if (fresh !== selected) setSelected(fresh);
    }, [status, selected, setSelected]);

    // Daemon updates latency/bytes/handshake without pushing a fresh status
    // snapshot, so tick locally to keep relative timestamps live.
    const [now, setNow] = useState(() => Date.now());
    useEffect(() => {
        if (!selected) return;
        const id = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(id);
    }, [selected]);

    const [refreshing, setRefreshing] = useState(false);
    const onRefresh = useCallback(async () => {
        if (refreshing) return;
        setRefreshing(true);
        const MIN_SPIN_MS = 600;
        const minDelay = new Promise<void>((r) => setTimeout(r, MIN_SPIN_MS));
        try {
            await Promise.all([refresh(), minDelay]);
        } finally {
            setRefreshing(false);
        }
    }, [refresh, refreshing]);

    useEffect(() => {
        if (!selected) return;
        const onKey = (e: KeyboardEvent) => {
            if (e.key === "Escape") {
                setSelected(null);
                return;
            }
            if (e.key === (dir === "rtl" ? "ArrowRight" : "ArrowLeft")) {
                const target = e.target as HTMLElement | null;
                const tag = target?.tagName;
                if (tag === "INPUT" || tag === "TEXTAREA" || target?.isContentEditable) return;
                setSelected(null);
            }
        };
        globalThis.addEventListener("keydown", onKey);
        return () => globalThis.removeEventListener("keydown", onKey);
    }, [selected, setSelected, dir]);

    const dialogRef = useRef<HTMLDivElement>(null);
    const backButtonRef = useRef<HTMLButtonElement>(null);

    useEffect(() => {
        if (!selected) return;
        // Defer focus until the slide-in animation has started rendering.
        // preventScroll avoids the browser scrolling the parent to chase the
        // still-offscreen button, which lands as a stutter at the end of the slide.
        requestAnimationFrame(() => backButtonRef.current?.focus({ preventScroll: true }));
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [selected?.pubKey]);

    const getFocusable = (): HTMLElement[] => {
        const root = dialogRef.current;
        if (!root) return [];
        const sel =
            "button:not([disabled]), [href], input:not([disabled]), select:not([disabled])," +
            ' textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
        return Array.from(root.querySelectorAll<HTMLElement>(sel)).filter(
            (el) => el.offsetParent !== null || el === document.activeElement,
        );
    };

    const onDialogKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
        if (e.key !== "Tab") return;
        const focusables = getFocusable();
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement as HTMLElement | null;
        if (e.shiftKey) {
            if (active === first || !active || !dialogRef.current?.contains(active)) {
                e.preventDefault();
                last.focus();
            }
        } else if (active === last) {
            e.preventDefault();
            first.focus();
        }
    };

    return (
        <AnimatePresence>
            {selected && (
                <motion.div
                    ref={dialogRef}
                    role={"dialog"}
                    aria-modal={"true"}
                    aria-labelledby={"nb-peer-detail-title"}
                    onKeyDown={onDialogKeyDown}
                    initial={{ x: offscreenX }}
                    animate={{ x: 0 }}
                    exit={{ x: offscreenX }}
                    transition={transition}
                    style={{ willChange: "transform" }}
                    className={cn("absolute inset-0 z-20 flex flex-col", "bg-nb-gray-940")}
                >
                    <div
                        className={cn(
                            "flex shrink-0 items-center gap-3",
                            "h-12 border-b border-nb-gray-910 px-3",
                        )}
                    >
                        <button
                            ref={backButtonRef}
                            type={"button"}
                            tabIndex={0}
                            onClick={() => setSelected(null)}
                            aria-label={t("common.close")}
                            className={cn(
                                "flex h-8 w-8 shrink-0 items-center justify-center rounded-md",
                                "text-nb-gray-300 hover:bg-nb-gray-910 hover:text-nb-gray-100",
                                "cursor-default outline-hidden transition-colors",
                                "focus-visible:ring-2 focus-visible:ring-nb-gray-50/60 focus-visible:ring-offset-2 focus-visible:ring-offset-nb-gray-940",
                                "wails-no-draggable",
                            )}
                        >
                            <ArrowLeftIcon
                                size={16}
                                aria-hidden={"true"}
                                className={"rtl:-scale-x-100"}
                            />
                        </button>
                        <Tooltip content={t(peerStatusLabelKey(selected.connStatus))} side={"top"}>
                            <span
                                aria-hidden={"true"}
                                className={cn(
                                    "h-2 w-2 shrink-0 rounded-full",
                                    dotClass(selected.connStatus),
                                )}
                            />
                        </Tooltip>
                        <CopyToClipboard
                            message={selected.fqdn || selected.ip}
                            size={11}
                            className={"min-w-0 flex-1"}
                            iconClassName={"top-[2px]"}
                        >
                            <span
                                id={"nb-peer-detail-title"}
                                className={"truncate text-sm font-medium text-nb-gray-100"}
                            >
                                {shortenDns(selected.fqdn) || selected.ip}
                            </span>
                        </CopyToClipboard>
                        <Tooltip content={t("peers.details.refresh")}>
                            <button
                                type={"button"}
                                tabIndex={0}
                                onClick={onRefresh}
                                disabled={refreshing}
                                aria-label={t("peers.details.refresh")}
                                aria-busy={refreshing}
                                className={cn(
                                    "flex h-8 w-8 shrink-0 items-center justify-center rounded-md",
                                    "text-nb-gray-300 hover:bg-nb-gray-910 hover:text-nb-gray-100",
                                    "cursor-default outline-hidden transition-colors",
                                    "focus-visible:ring-2 focus-visible:ring-nb-gray-50/60 focus-visible:ring-offset-2 focus-visible:ring-offset-nb-gray-940",
                                    "wails-no-draggable",
                                    "disabled:opacity-50 disabled:hover:bg-transparent",
                                )}
                            >
                                <RefreshCwIcon
                                    size={14}
                                    aria-hidden={"true"}
                                    className={refreshing ? "animate-spin" : undefined}
                                />
                            </button>
                        </Tooltip>
                    </div>
                    <ScrollArea.Root
                        dir={dir}
                        type={"auto"}
                        className={"min-h-0 flex-1 overflow-hidden"}
                    >
                        <ScrollArea.Viewport className={"h-full w-full"}>
                            <PeerDetails peer={selected} now={now} />
                        </ScrollArea.Viewport>
                        <ScrollArea.Scrollbar
                            orientation={"vertical"}
                            className={cn(
                                "flex touch-none transition-colors select-none",
                                "w-1.5 bg-transparent py-1",
                            )}
                        >
                            <ScrollArea.Thumb
                                className={
                                    "relative flex-1 rounded-full bg-nb-gray-800 hover:bg-nb-gray-700"
                                }
                            />
                        </ScrollArea.Scrollbar>
                    </ScrollArea.Root>
                    {/* Keyed on the peer so a staged clipboard confirmation
                        cannot carry over to a different recipient when the
                        selection changes. */}
                    <PeerSendActions key={selected.pubKey} peer={selected} />
                </motion.div>
            )}
        </AnimatePresence>
    );
};

const PeerSendActions = ({ peer }: { peer: PeerStatus }) => {
    const { t } = useTranslation();
    const { setSection } = useNavSection();
    const { setSelected } = usePeerDetail();
    const [menuOpen, setMenuOpen] = useState(false);
    const [clipboard, setClipboard] = useState("");
    const [error, setError] = useState<string | null>(null);
    const [pendingText, setPendingText] = useState<string | null>(null);
    const [secret, setSecret] = useState(false);
    // Deliberately not gated on connStatus: an idle peer is the normal resting
    // state under lazy connections, and the outgoing packets of the transfer are
    // exactly what wakes it. Only a peer without an overlay address has nothing
    // to dial.
    const canSend = peer.ip !== "";

    useEffect(() => {
        if (!menuOpen) return;
        let cancelled = false;
        FileDrop.ClipboardText()
            .then((text) => {
                if (!cancelled) setClipboard(text ?? "");
            })
            .catch(() => {
                if (!cancelled) setClipboard("");
            });
        return () => {
            cancelled = true;
        };
    }, [menuOpen]);

    const finishSend = () => {
        setSelected(null);
        setSection("files");
    };

    const sendFiles = async () => {
        setMenuOpen(false);
        setError(null);
        try {
            const paths = await FileDrop.PickFiles();
            if (!paths || paths.length === 0) return;
            await FileDrop.Send(peer.pubKey, paths, "", false);
            finishSend();
        } catch (e) {
            setError(formatErrorMessage(e));
        }
    };

    // Clipboard text is shown for confirmation first: sending it blind gave no
    // way to tell what was about to leave the machine.
    const stageClipboard = () => {
        setMenuOpen(false);
        setError(null);
        if (!clipboard) {
            setError(t("peers.details.sendClipboard.empty"));
            return;
        }
        setPendingText(clipboard);
    };

    // Sends the staged text rather than re-reading, so what was confirmed is
    // what goes out.
    const confirmClipboard = async () => {
        if (pendingText === null) return;
        setError(null);
        try {
            await FileDrop.Send(peer.pubKey, [], pendingText, secret);
            setPendingText(null);
            setSecret(false);
            finishSend();
        } catch (e) {
            setError(formatErrorMessage(e));
        }
    };

    return (
        <div className={cn("shrink-0 px-6 py-3.5", "border-t border-nb-gray-910")}>
            {pendingText === null ? (
                <div className={"flex items-center justify-end"}>
                    <DropdownMenu modal={false} open={menuOpen} onOpenChange={setMenuOpen}>
                        <DropdownMenuTrigger asChild className={"wails-no-draggable"}>
                            <Button
                                variant={"primary"}
                                size={"xs"}
                                disabled={!canSend}
                                aria-haspopup={"menu"}
                                aria-expanded={menuOpen}
                            >
                                <UploadIcon size={12} aria-hidden={"true"} />
                                {t("peers.details.send")}
                                <ChevronDownIcon
                                    size={12}
                                    aria-hidden={"true"}
                                    className={cn(
                                        "transition-transform duration-150",
                                        menuOpen && "rotate-180",
                                    )}
                                />
                            </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent
                            side={"top"}
                            align={"end"}
                            sideOffset={6}
                            className={"min-w-44 select-none"}
                            onEscapeKeyDown={(e) => e.stopPropagation()}
                        >
                            <DropdownMenuItem onClick={() => void sendFiles()}>
                                <div className={"flex w-full items-center gap-2"}>
                                    <FileIcon size={14} aria-hidden={"true"} />
                                    <span className={"flex-1"}>
                                        {t("peers.details.sendMenu.file")}
                                    </span>
                                </div>
                            </DropdownMenuItem>
                            <DropdownMenuItem disabled={!clipboard} onClick={stageClipboard}>
                                <div className={"flex w-full items-center gap-2"}>
                                    <ClipboardIcon size={14} aria-hidden={"true"} />
                                    <span className={"flex-1"}>
                                        {t("peers.details.sendMenu.clipboard")}
                                    </span>
                                    {!clipboard && (
                                        <span className={"text-[0.65rem] text-nb-gray-400"}>
                                            {t("peers.details.sendClipboard.empty")}
                                        </span>
                                    )}
                                </div>
                            </DropdownMenuItem>
                        </DropdownMenuContent>
                    </DropdownMenu>
                </div>
            ) : (
                <div className={"flex flex-col gap-2"}>
                    <ClipboardEditor text={pendingText} onChange={setPendingText} masked={secret} />
                    <div className={"flex items-center justify-end gap-2"}>
                        <SecretToggle checked={secret} onChange={setSecret} className={"mr-auto"} />
                        <Button
                            variant={"secondary"}
                            size={"xs"}
                            onClick={() => {
                                setPendingText(null);
                                setSecret(false);
                                setError(null);
                            }}
                        >
                            {t("common.cancel")}
                        </Button>
                        <Button
                            variant={"primary"}
                            size={"xs"}
                            disabled={pendingText === ""}
                            onClick={() => void confirmClipboard()}
                        >
                            <ClipboardIcon size={12} aria-hidden={"true"} />
                            {t("peers.details.sendClipboard")}
                        </Button>
                    </div>
                </div>
            )}
            {error && <div className={"mt-2 text-xs text-red-400"}>{error}</div>}
        </div>
    );
};

const PeerDetails = ({ peer, now }: { peer: PeerStatus; now: number }) => {
    const { t } = useTranslation();
    const formatAge = (unix: number, fallback: string): string => {
        if (!Number.isFinite(unix) || unix <= 0) return fallback;
        const diff = Math.floor(now / 1000 - unix);
        if (diff < 1) return t("peers.details.justNow");
        return formatRelative(unix, now) ?? fallback;
    };
    const lastHandshake = formatAge(peer.lastHandshakeUnix, t("peers.details.never"));
    const statusSince = formatAge(peer.connStatusUpdateUnix, DASH);
    const isConnected = peer.connStatus === "Connected";
    const connectionLabel = peer.relayed ? t("peers.details.relayed") : t("peers.details.p2p");

    return (
        <ul className={"flex flex-col divide-y divide-nb-gray-920"}>
            <Row icon={MapPinIcon} label={t("peers.details.netbirdIp")}>
                {peer.ip ? (
                    <CopyToClipboard
                        message={peer.ip}
                        alwaysShowIcon
                        className={"max-w-full"}
                        iconClassName={"top-0"}
                    >
                        <span className={"font-mono"}>{peer.ip}</span>
                    </CopyToClipboard>
                ) : (
                    DASH
                )}
            </Row>
            {peer.ipv6 && (
                <Row icon={MapPinIcon} label={t("peers.details.netbirdIpv6")}>
                    <CopyToClipboard
                        message={peer.ipv6}
                        alwaysShowIcon
                        className={"max-w-full min-w-0"}
                        iconClassName={"top-0"}
                    >
                        <TruncatedRowValue value={peer.ipv6} mono />
                    </CopyToClipboard>
                </Row>
            )}
            {isConnected && (
                <Row icon={ChevronsLeftRightEllipsisIcon} label={t("peers.details.connection")}>
                    <span className={"whitespace-nowrap"}>{connectionLabel}</span>
                </Row>
            )}
            {peer.relayed && (
                <Row icon={WaypointsIcon} label={t("peers.details.relayAddress")}>
                    {peer.relayAddress ? (
                        <CopyToClipboard
                            message={peer.relayAddress}
                            alwaysShowIcon
                            className={"max-w-full min-w-0"}
                            iconClassName={"top-0"}
                        >
                            <TruncatedRowValue value={peer.relayAddress} mono />
                        </CopyToClipboard>
                    ) : (
                        DASH
                    )}
                </Row>
            )}
            {peer.latencyMs > 0 && (
                <Row icon={GaugeIcon} label={t("peers.details.latency")}>
                    <span className={cn("tabular-nums", latencyColor(peer.latencyMs))}>
                        {peer.latencyMs} ms
                    </span>
                </Row>
            )}
            {(peer.bytesRx > 0 || peer.bytesTx > 0) && (
                <Row icon={ArrowUpDownIcon} label={t("peers.details.bytes")}>
                    <div
                        className={
                            "flex items-center justify-end gap-3 font-medium text-nb-gray-300"
                        }
                    >
                        <div className={"flex items-center gap-1.5 whitespace-nowrap"}>
                            <ArrowDownIcon
                                size={13}
                                aria-hidden={"true"}
                                className={"text-sky-400"}
                            />
                            <span className={"sr-only"}>{t("peers.details.bytesReceived")}:</span>
                            <span className={"tabular-nums"}>{formatBytes(peer.bytesRx)}</span>
                        </div>
                        <div className={"flex items-center gap-1.5 whitespace-nowrap"}>
                            <ArrowUpIcon
                                size={13}
                                aria-hidden={"true"}
                                className={"text-netbird"}
                            />
                            <span className={"sr-only"}>{t("peers.details.bytesSent")}:</span>
                            <span className={"tabular-nums"}>{formatBytes(peer.bytesTx)}</span>
                        </div>
                    </div>
                </Row>
            )}
            <Row icon={HandshakeIcon} label={t("peers.details.lastHandshake")}>
                {lastHandshake}
            </Row>
            <Row icon={ClockIcon} label={t("peers.details.statusSince")}>
                {statusSince}
            </Row>
            {peer.networks.length > 0 && (
                <Row icon={Layers3Icon} label={t("peers.details.networks")}>
                    <ResourcesValue networks={peer.networks} />
                </Row>
            )}
            <IceRow
                icon={MonitorIcon}
                baseLabel={t("peers.details.localIce")}
                type={peer.localIceCandidateType}
                endpoint={peer.localIceCandidateEndpoint}
            />
            <IceRow
                icon={Radio}
                baseLabel={t("peers.details.remoteIce")}
                type={peer.remoteIceCandidateType}
                endpoint={peer.remoteIceCandidateEndpoint}
            />
            <Row icon={KeyRoundIcon} label={t("peers.details.publicKey")}>
                {peer.pubKey ? (
                    <CopyToClipboard
                        message={peer.pubKey}
                        alwaysShowIcon
                        className={"max-w-full min-w-0"}
                        iconClassName={"top-0"}
                    >
                        <TruncatedRowValue value={peer.pubKey} mono />
                    </CopyToClipboard>
                ) : (
                    DASH
                )}
            </Row>
        </ul>
    );
};

type RowProps = {
    icon: ComponentType<LucideProps>;
    iconClassName?: string;
    label: string;
    children: ReactNode;
};

type IceRowProps = {
    icon: ComponentType<LucideProps>;
    baseLabel: string;
    type: string;
    endpoint: string;
};

const capitalize = (s: string): string => (s ? s[0].toUpperCase() + s.slice(1) : s);

const IceRow = ({ icon, baseLabel, type, endpoint }: IceRowProps) => {
    if (!type && !endpoint) return null;
    const label = type ? `${baseLabel} (${capitalize(type)})` : baseLabel;
    return (
        <Row icon={icon} label={label}>
            {endpoint ? (
                <CopyToClipboard
                    message={endpoint}
                    alwaysShowIcon
                    className={"max-w-full min-w-0"}
                    iconClassName={"top-0"}
                >
                    <TruncatedRowValue value={endpoint} mono />
                </CopyToClipboard>
            ) : (
                <span className={"truncate"}>{capitalize(type)}</span>
            )}
        </Row>
    );
};

const ResourcesValue = ({ networks }: { networks: string[] }) => (
    <ResourcesPopover networks={networks} />
);

const ResourcesPopover = ({ networks }: { networks: string[] }) => {
    const [open, setOpen] = useState(false);

    return (
        <Popover.Root open={open} onOpenChange={setOpen}>
            <Popover.Trigger asChild>
                <button
                    type={"button"}
                    tabIndex={0}
                    aria-haspopup={"dialog"}
                    aria-expanded={open}
                    className={cn(
                        "inline-flex shrink-0 items-center gap-1 rounded-sm",
                        "bg-nb-gray-930 hover:bg-nb-gray-910/80 data-[state=open]:bg-nb-gray-910",
                        "border border-nb-gray-900",
                        "py-1 ps-2.5 pe-2 text-xs font-medium text-nb-gray-300",
                        "wails-no-draggable cursor-default outline-hidden transition-all",
                        "focus-visible:ring-2 focus-visible:ring-nb-gray-50/60 focus-visible:ring-offset-2 focus-visible:ring-offset-nb-gray-940",
                    )}
                >
                    {networks.length}
                    <ChevronDownIcon
                        size={12}
                        aria-hidden={"true"}
                        className={cn("transition-transform duration-150", open && "rotate-180")}
                    />
                </button>
            </Popover.Trigger>
            <Popover.Portal>
                <Popover.Content
                    side={"bottom"}
                    align={"end"}
                    sideOffset={6}
                    onOpenAutoFocus={(e) => e.preventDefault()}
                    className={cn(
                        "z-50 max-h-72 max-w-[280px] min-w-64 overflow-auto",
                        "rounded-lg border border-nb-gray-900 bg-nb-gray-935",
                        "p-1 text-nb-gray-200 shadow-lg outline-hidden",
                        "flex flex-col",
                    )}
                >
                    {networks.map((n, i) => (
                        <Fragment key={n}>
                            {i > 0 && <div className={"-mx-1 my-1 h-px bg-nb-gray-910"} />}
                            <ResourceRow value={n} />
                        </Fragment>
                    ))}
                </Popover.Content>
            </Popover.Portal>
        </Popover.Root>
    );
};

const ResourceRow = ({ value }: { value: string }) => {
    const { t } = useTranslation();
    const [copied, setCopied] = useState(false);
    const isFocusVisible = useFocusVisible();
    const handleClick = async () => {
        if (!value) return;
        try {
            await navigator.clipboard.writeText(value);
            setCopied(true);
            setTimeout(() => setCopied(false), 500);
        } catch (e) {
            console.warn("copy resource to clipboard failed", e);
        }
    };
    return (
        <button
            type={"button"}
            onClick={handleClick}
            tabIndex={0}
            aria-label={`${t("common.copy")} ${value}`}
            className={cn(
                "group/resourcerow relative flex items-center justify-between gap-3",
                "rounded-md px-2 py-1.5 text-start",
                "text-nb-gray-200 hover:bg-nb-gray-900 hover:text-nb-gray-50",
                "cursor-default outline-hidden transition-colors",
                isFocusVisible &&
                    "focus-visible:ring-2 focus-visible:ring-nb-gray-50/60 focus-visible:ring-inset",
            )}
        >
            <span className={"min-w-0 truncate font-mono text-[0.75rem]"}>{value}</span>
            <span
                aria-hidden={"true"}
                className={"inline-flex shrink-0 items-center text-nb-gray-200"}
            >
                {copied ? <CheckIcon size={11} /> : <CopyIcon size={11} />}
            </span>
        </button>
    );
};

const TruncatedRowValue = ({ value, mono }: { value: string; mono?: boolean }) => (
    <TruncatedText
        text={value}
        dir={mono ? "ltr" : "auto"}
        className={cn(
            "inline-block max-w-[260px] min-w-0 truncate align-middle",
            mono && "font-mono",
        )}
    />
);

const Row = ({ icon: Icon, iconClassName, label, children }: RowProps) => (
    <li className={"flex min-w-0 items-center gap-2 px-5 py-4 text-xs text-nb-gray-100"}>
        <Icon
            size={14}
            aria-hidden={"true"}
            className={cn("shrink-0 text-nb-gray-100", iconClassName)}
        />
        <span className={"shrink-0 font-semibold text-nb-gray-200"}>{label}</span>
        <span
            className={cn(
                "min-w-0 flex-1 ps-8 text-end",
                "font-medium text-nb-gray-350",
                "flex items-center justify-end",
            )}
        >
            {children}
        </span>
    </li>
);
