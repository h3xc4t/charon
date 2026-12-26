/** Sockets and their addresses. */

import { CharonError, invalid } from "./errors.ts";
import { File, numbered } from "./files.ts";
import type {
  FileArguments,
  NativeAddress,
  NativeDatagram,
  NativeEngine,
  Started,
} from "./native.ts";
import { act, chunks, type OperationOptions, run, stream, U32, whole } from "./run.ts";

// The numbers of the C API.
const FAMILIES = { ipv4: 1, ipv6: 2, unix: 3, unixAbstract: 4, vsock: 5 } as const;
const KINDS = { stream: 1, datagram: 2, sequenced: 3 } as const;
const OPTIONS = {
  noDelay: 1,
  keepAlive: 2,
  broadcast: 4,
  reuseAddress: 8,
  sharePort: 16,
  ipv6Only: 32,
  dualStack: 64,
} as const;
const DIRECTIONS = { receive: 1, send: 2, both: 3 } as const;

const STREAM_OPTIONS = {
  noDelay: 1,
  keepAlive: 2,
  linger: 3,
  receiveBuffer: 4,
  sendBuffer: 5,
  ttl: 6,
  hopLimit: 7,
  typeOfService: 8,
  trafficClass: 9,
  notSentLow: 10,
  receiveLow: 11,
  maxSegment: 12,
  ackFrequency: 13,
  keepAliveTimes: 14,
  busyPoll: 15,
  preferBusyPoll: 16,
  busyPollBudget: 17,
  maxPacingRate: 18,
  mark: 19,
  priority: 20,
  quickAck: 21,
  userTimeout: 22,
  thinLinearTimeouts: 23,
  cork: 24,
  noPush: 25,
  connectTimeout: 26,
  serviceType: 27,
  userCookie: 28,
  vsockBuffer: 29,
  vsockBufferMin: 30,
  vsockBufferMax: 31,
  vsockConnectTimeout: 32,
  keepAliveIdle: 33,
  keepAliveInterval: 34,
  keepAliveCount: 35,
  fastOpen: 36,
  segmentSize: 37,
  multicastLoop: 38,
  multicastLoopIpv6: 39,
  multicastTtl: 40,
  multicastHops: 41,
  multicastInterface: 42,
  multicastInterfaceIpv6: 43,
  deferAccept: 44,
  freeBind: 45,
  transparent: 46,
  tcpTimestamps: 47,
  processor: 48,
  failOnIcmpError: 49,
  randomPort: 50,
  reuseUnicastPort: 51,
  portScalability: 52,
  incomingCpu: 53,
  routingTable: 54,
  boundInterface: 55,
  shareWithUser: 56,
  coalesce: 57,
  reportHopLimit: 58,
  reportTrafficClass: 59,
  reportTimestamp: 60,
  reportDestination: 61,
  transmitReports: 62,
  transmitClock: 63,
} as const;
const NAME_OPTIONS = { congestion: 1, tcpStack: 2, device: 3 } as const;

/** The values of the option "serviceType". */
export const ServiceType = {
  /** Ordinary traffic, the default. */
  bestEffort: 0,
  /** Transfers that nobody waits for. */
  background: 1,
  /** Call signalling. */
  signaling: 2,
  /** Video of a call. */
  interactiveVideo: 3,
  /** Voice of a call. */
  interactiveVoice: 4,
  /** Audio and video that reacts to the user. */
  responsiveMedia: 5,
  /** Audio and video that is streamed ahead. */
  streamingMedia: 6,
  /** Operation and management of networks. */
  management: 7,
  /** Data that a user waits for. */
  responsiveData: 8,
} as const;

const U64 = 0xffff_ffff_ffff_ffffn;
const LINGER_OFF = 0xffff_ffff_ffff_ffffn;

/**
 * An option of a stream socket. A system refuses one that it does not have.
 *
 * "notSentLow": The unsent bytes below which the socket is ready to write. Linux and Apple systems.
 * "receiveLow": The bytes that make the socket ready to read, at least 1. Not on Windows.
 * "maxSegment": The largest segment in bytes, at least 1. Not on Windows. Apple systems want a
 * connected socket.
 * "ackFrequency": The segments received before an acknowledgement. Windows, where version 11 takes only 1.
 * "keepAliveTimes": Probe an idle connection: the milliseconds before the first probe, shifted left
 * by 32 bits, plus those between probes. Windows.
 * "busyPoll": The nanoseconds for which a receive polls the queue of the device. Linux.
 * "preferBusyPoll": Prefer polling to interrupts: 0 or 1. Linux.
 * "busyPollBudget": The packets of one poll. Linux.
 * "maxPacingRate": The highest rate for sending in bytes per second, where 0xffffffff is no limit.
 * Linux.
 * "mark": The mark for routing. Linux.
 * "priority": The priority in queues. Linux.
 * "quickAck": Acknowledge at once: 0 or 1. The system may turn it off again. Linux.
 * "userTimeout": The nanoseconds for which sent data may stay unacknowledged. 0 restores the
 * default. Linux.
 * "thinLinearTimeouts": Retransmit thin streams at a constant interval: 0 or 1. Linux.
 * "cork": Hold back partial segments: 0 or 1. 0 sends them. Linux.
 * "noPush": Hold back partial segments: 0 or 1. Apple systems.
 * "connectTimeout": The nanoseconds after which connecting fails, in whole seconds. 0 restores the
 * default. Apple systems.
 * "serviceType": What the traffic is for, a number of {@link ServiceType}. Apple systems.
 * "userCookie": A number that the firewall can match. FreeBSD.
 * "vsockBuffer": The size of the buffer of a VM socket. Linux.
 * "vsockBufferMin": The smallest buffer of a VM socket. Linux.
 * "vsockBufferMax": The largest buffer of a VM socket. Linux.
 * "vsockConnectTimeout": The nanoseconds for which connecting a VM socket waits. 0 restores the
 * default. Linux.
 *
 * The rest is only for the `settings` of a new socket:
 *
 * "keepAliveIdle": The nanoseconds before the first probe of an idle connection, rounded up to a
 * second. It turns probes on, as do the next two.
 * "keepAliveInterval": The nanoseconds between probes, rounded up to a second.
 * "keepAliveCount": The probes without an answer that end a connection, at least 1.
 * "fastOpen": Send data with the first packet of a connection: 0 or 1.
 * "segmentSize": The bytes of each datagram that the system cuts a larger send into, from 1 to
 * 65535. Linux.
 * "multicastLoop": Give this machine its own IPv4 multicast datagrams: 0 or 1.
 * "multicastLoopIpv6": Give this machine its own IPv6 multicast datagrams: 0 or 1.
 * "multicastTtl": The TTL of IPv4 multicast datagrams, up to 255.
 * "multicastHops": The hop limit of IPv6 multicast datagrams, up to 255.
 * "multicastInterface": The interface that sends IPv4 multicast datagrams, as one of its
 * addresses: 0x7f000001 is 127.0.0.1.
 * "multicastInterfaceIpv6": The interface that sends IPv6 multicast datagrams, as its index.
 * "deferAccept": The nanoseconds for which a connection waits for data before it is accepted,
 * rounded up to a second. Linux, FreeBSD and DragonFly, of which only Linux uses the time.
 * "freeBind": Allow binding to an address that this machine does not have: 0 or 1. Some Unix
 * systems.
 * "transparent": Take connections for addresses of others: 0 or 1. Some Unix systems, with a
 * privilege.
 * "tcpTimestamps": Use the timestamps of TCP: 0 or 1. Windows.
 * "processor": The processor that handles the connection: its number, plus its group shifted left
 * by 32 bits, plus the NUMA node shifted left by 16 bits. Windows.
 * "failOnIcmpError": End a connection attempt at the first ICMP error: 0 or 1. Windows.
 * "randomPort": Take a random free port: 0 or 1. Windows and Apple systems.
 * "reuseUnicastPort": Take the local port as late as possible, so that connections can share it:
 * 0 or 1. Windows.
 * "portScalability": Take free ports for each local address and not for all of them: 0 or 1.
 * Windows.
 * "incomingCpu": Prefer this socket, among those that share its port, for packets that this
 * processor received. Linux.
 * "routingTable": The routing table. FreeBSD.
 * "boundInterface": Use only the interface with this index. Apple systems.
 * "shareWithUser": Let other processes of the same user share the port: 0 or 1. Apple systems.
 * "coalesce": Give several datagrams of one sender at once: 0 or 1. The segment size of the
 * details then divides them. Linux.
 * "reportHopLimit": Report the TTL or the hop limit of each datagram: 0 or 1.
 * "reportTrafficClass": Report the type of service or the traffic class of each datagram: 0 or 1.
 * "reportTimestamp": Report when the system received each datagram: 0 or 1.
 * "reportDestination": Report the address and the interface where each datagram arrived: 0 or 1.
 * Unix systems.
 * "transmitReports": Report when each datagram was sent: 0 or 1. Linux.
 * "transmitClock": Take a time to send with each datagram: 1 for the time of day, 2 for the
 * monotonic clock, 3 for the time since the start of the machine or 4 for TAI, plus 16 if it is
 * the latest time, and 32 to report a missed one as an error of the socket. Linux.
 */
export type StreamOption = keyof typeof STREAM_OPTIONS;
/**
 * "congestion" is of Linux and FreeBSD, and "tcpStack" of FreeBSD. "device" is the name of the only
 * network interface to use, up to 15 bytes, of a new socket on Linux.
 */
export type NameOption = keyof typeof NAME_OPTIONS;
export type Family = keyof typeof FAMILIES;
export type SocketKind = keyof typeof KINDS;
export type Direction = keyof typeof DIRECTIONS;

/** The address of a socket. */
export type Address =
  | {
      readonly family: "ipv4" | "ipv6";
      /** The address as text, without a scope. */
      readonly address: string;
      readonly port: number;
      /** The number of the interface of a link-local IPv6 address. */
      readonly scope?: number;
    }
  | { readonly family: "unix"; readonly path: string }
  /** A name without a file, on Linux. */
  | { readonly family: "unixAbstract"; readonly name: Uint8Array }
  /** A virtual machine, on Linux and macOS. */
  | { readonly family: "vsock"; readonly cid: number; readonly port: number };

export interface SocketOptions extends OperationOptions {
  /** How it carries data: "stream" by default. */
  readonly kind?: SocketKind;
  /** Send small amounts at once. */
  readonly noDelay?: boolean;
  readonly keepAlive?: boolean;
  readonly broadcast?: boolean;
  /** Allow binding to an address that old connections still use. */
  readonly reuseAddress?: boolean;
  /** Let several sockets listen on one port. Not with `reuseAddress`. */
  readonly sharePort?: boolean;
  readonly ipv6Only?: boolean;
  /** Take IPv4 on an IPv6 socket too. Not with `ipv6Only`. */
  readonly dualStack?: boolean;
  /**
   * More options, which are set before anything else can use the socket. If one fails, there is no
   * socket.
   */
  readonly settings?: Readonly<
    Partial<Record<StreamOption, number | bigint | "off"> & Record<NameOption, string>>
  >;
  /**
   * A multicast group to join. `interface` is 0 for one that the system takes, else for IPv4 an
   * address of it as a number, 0x7f000001 for 127.0.0.1, and for IPv6 its index.
   */
  readonly multicastGroup?: { readonly address: string; readonly interface?: number };
}

/** How to send a datagram. A system without one of them refuses it. */
export interface SendDetails {
  /**
   * The IP address of this machine to send from. On FreeBSD the socket must be bound to a port of the
   * unspecified address.
   */
  readonly source?: string;
  /** The index of the interface to use, or 0. For IPv4 not on FreeBSD. */
  readonly interface?: number;
  /** Not 0 if the system cuts the data into datagrams of this size. Linux. */
  readonly segmentSize?: number;
  /** When to send it, in nanoseconds of the clock of the setting "transmitClock". Linux. */
  readonly transmitTime?: bigint;
  /** Send without the copy of the kernel, as for `sendZeroCopy`. */
  readonly zeroCopy?: boolean;
}

const STAGES = { scheduled: 1n, sent: 2n, acknowledged: 3n } as const;

/** When a datagram was sent. */
export interface TransmitReport {
  /** Counts the sends of the socket from 0 on. */
  readonly id: number;
  /** It entered the packet scheduler, the driver of the device got it, or for TCP the peer did. */
  readonly stage: keyof typeof STAGES;
  /** Nanoseconds since 1970. */
  readonly time: bigint;
}

/** What a socket reports of a datagram, if its settings turned it on. */
export interface DatagramDetails {
  /** When the system received it, in nanoseconds since 1970. */
  readonly timestamp?: bigint;
  /** The TTL of IPv4 or the hop limit of IPv6. */
  readonly hopLimit?: number;
  /** The type of service of IPv4 or the traffic class of IPv6. */
  readonly trafficClass?: number;
  /** The address to which it was sent, with port 0. */
  readonly destination?: Address;
  /** The index of the interface where it arrived, or 0. */
  readonly interface: number;
  /** Not 0 if the data is several datagrams, each of this size but the last, maybe shorter. */
  readonly segmentSize: number;
  /** The system had more details than there was room for. */
  readonly incomplete: boolean;
  /** It is lost where one datagram ends and the next one begins. */
  readonly undivided: boolean;
}

/** A datagram that was received. */
export interface Datagram {
  readonly data: Uint8Array<ArrayBuffer>;
  /** Who sent it, if the system told. */
  readonly sender?: Address;
  /** The datagram was longer. The rest is gone. */
  readonly truncated: boolean;
  /** What else the socket reports. */
  readonly details: DatagramDetails;
}

/** Open files that came over a Unix-domain socket. Close them. */
export interface ReceivedFiles {
  /** The byte that came with them. */
  readonly marker: number;
  /** The files. Use `Engine.asSocket` for a socket. */
  readonly files: File[];
}

export interface ResolveOptions extends OperationOptions {
  /** The port that each address gets. */
  readonly port?: number;
  /** Only addresses of this family. */
  readonly family?: "ipv4" | "ipv6";
}

const PORTS = 0xffff;

function raw(address: Address): FileArguments {
  const flags = numbered(FAMILIES, address.family);
  switch (address.family) {
    case "ipv4":
    case "ipv6":
      return {
        flags,
        path: address.address,
        offset: BigInt(whole(address.port, PORTS)),
        size: BigInt(whole(address.scope ?? 0, U32)),
      };
    case "unix":
      return { flags, data: new TextEncoder().encode(address.path) };
    case "unixAbstract":
      return { flags, data: address.name };
    case "vsock":
      return {
        flags,
        offset: BigInt(whole(address.port, U32)),
        size: BigInt(whole(address.cid, U32)),
      };
  }
}

function pathOf(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (error) {
    throw new CharonError({ kind: "Unsupported", osCode: 0 }, undefined, { cause: error });
  }
}

function detailed(found: NativeDatagram | undefined): DatagramDetails {
  const [timestamp = 0n, known = 0n, ...rest] = found?.numbers ?? [];
  const [hopLimit = 0, trafficClass = 0, segmentSize = 0, index = 0] = rest.map(Number);
  const destination = found?.destination && described(found.destination);
  return {
    ...(known & 1n ? { timestamp } : {}),
    ...(known & 2n ? { hopLimit } : {}),
    ...(known & 4n ? { trafficClass } : {}),
    ...(destination ? { destination } : {}),
    interface: index,
    segmentSize,
    incomplete: (known & 32n) !== 0n,
    undivided: (known & 64n) !== 0n,
  };
}

function described(found: NativeAddress): Address | undefined {
  const { family, port, number, text, bytes } = found;
  switch (family) {
    case 0:
      return undefined;
    case FAMILIES.ipv4:
      return { family: "ipv4", address: text, port };
    case FAMILIES.ipv6:
      return {
        family: "ipv6",
        address: text,
        port,
        ...(number === 0 ? {} : { scope: number }),
      };
    case FAMILIES.unix:
      return { family: "unix", path: pathOf(bytes) };
    case FAMILIES.unixAbstract:
      return { family: "unixAbstract", name: bytes };
    case FAMILIES.vsock:
      return { family: "vsock", cid: number, port };
    default:
      throw new CharonError({ kind: "Unsupported", osCode: 0 });
  }
}

export async function lookUp(
  native: NativeEngine,
  host: string,
  options: ResolveOptions,
): Promise<Address[]> {
  const { port = 0, family } = options;
  const flags = family === undefined ? 0 : numbered(FAMILIES, family);
  const request = { path: host, offset: BigInt(whole(port, PORTS)), flags };
  const start = (): Started => native.file("resolve", request);
  const { addresses = [] } = await run(native, options.signal, start);
  return addresses.map(described).filter((address) => address !== undefined);
}

/** Runs an operation that gives a socket. */
async function opened(
  native: NativeEngine,
  signal: AbortSignal | undefined,
  name: string,
  request: FileArguments,
): Promise<Socket> {
  const { file } = await run(native, signal, () => native.file(name, request));
  if (file === undefined) throw new CharonError({ kind: "Other", osCode: 0 });
  return new Socket(native, file);
}

function optionValue(value: number | bigint | "off"): bigint {
  const size =
    value === "off"
      ? LINGER_OFF
      : typeof value === "bigint"
        ? value
        : BigInt(whole(value, Number.MAX_SAFE_INTEGER));
  if (size < 0n || size > U64) throw invalid();
  return size;
}

const MULTICAST_GROUP = 4;

/** An option as the library reads it: its number, the length of its name, its value and its name. */
function packed(option: number, value: bigint, name = ""): Uint8Array {
  const text = new TextEncoder().encode(name);
  const bytes = new Uint8Array(16 + text.length);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, option, true);
  view.setUint32(4, text.length, true);
  view.setBigUint64(8, value, true);
  bytes.set(text, 16);
  return bytes;
}

function settingsOf({ settings = {}, multicastGroup: group }: SocketOptions): Uint8Array {
  const entries: Uint8Array[] = [];
  for (const [name, value] of Object.entries(settings)) {
    if (Object.hasOwn(NAME_OPTIONS, name)) {
      if (typeof value !== "string" || value === "") throw invalid();
      entries.push(packed(numbered<string>(NAME_OPTIONS, name), 0n, value));
    } else {
      if (typeof value === "string" && value !== "off") throw invalid();
      entries.push(packed(numbered<string>(STREAM_OPTIONS, name), optionValue(value)));
    }
  }
  if (group !== undefined) {
    if (group.address === "") throw invalid();
    const index = BigInt(whole(group.interface ?? 0, U32));
    entries.push(packed(MULTICAST_GROUP, index, group.address));
  }
  return Buffer.concat(entries);
}

export async function createSocket(
  native: NativeEngine,
  family: Family,
  options: SocketOptions,
): Promise<Socket> {
  const given: Readonly<Record<string, unknown>> = { ...options };
  let flags = 0;
  for (const [name, flag] of Object.entries(OPTIONS)) {
    if (given[name] === true) flags |= flag;
  }
  const request = {
    offset: BigInt(numbered(FAMILIES, family)),
    size: BigInt(numbered(KINDS, options.kind ?? "stream")),
    flags,
    data: settingsOf(options),
  };
  return opened(native, options.signal, "socket", request);
}

/** A socket. Close it. The engine closes it at the latest. */
export class Socket implements AsyncDisposable {
  readonly #native: NativeEngine;
  readonly #number: bigint;
  /** The socket as a file, which reads, writes, polls and closes it too. */
  readonly file: File;

  /** @internal Use `Engine.socket`. */
  constructor(native: NativeEngine, number: bigint) {
    this.#native = native;
    this.#number = number;
    this.file = new File(native, number);
  }

  /** Gives the socket its own address. Port 0 takes a free one, which `localAddress` tells. */
  async bind(address: Address, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "bind", { ...raw(address), file: this.#number });
  }

  /**
   * Lets the socket take connections, of which at most `backlog` wait. The socket must have no
   * other operation, and takes none until this has ended: "Busy".
   */
  async listen(backlog = 128, options: OperationOptions = {}): Promise<void> {
    const size = BigInt(whole(backlog, U32));
    await act(this.#native, options.signal, "listen", { file: this.#number, size });
  }

  /** Takes a connection. An aborted call leaves no connection open. */
  async accept(options: OperationOptions = {}): Promise<Socket> {
    return opened(this.#native, options.signal, "accept", { file: this.#number });
  }

  /**
   * Takes connections with one operation, for `for await`. Close each. It fails with "Busy" once no
   * further file fits into the engine.
   */
  async *acceptStream(options: OperationOptions = {}): AsyncGenerator<Socket, void, undefined> {
    const connections = stream(this.#native, options.signal, "accept_stream", this.#number);
    for await (const { file } of connections) {
      if (file !== undefined) yield new Socket(this.#native, file);
    }
  }

  /**
   * Receives with one operation until the peer ends. Each item has bytes, or one datagram. It needs
   * `streamBuffers`. Leaving the loop early loses what has arrived.
   */
  receiveStream(
    options: OperationOptions = {},
  ): AsyncGenerator<Uint8Array<ArrayBuffer>, void, undefined> {
    return chunks(this.#native, options.signal, "receive_stream", this.#number);
  }

  /**
   * Connects the socket. Close the socket after a failure: its state is unknown. The family "unix"
   * needs the quirk "unixPathConnectMayBlock".
   */
  async connect(address: Address, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "connect", { ...raw(address), file: this.#number });
  }

  /** Receives up to `size` bytes. No bytes mean that the peer of a stream ended sending. */
  async receive(size: number, options: OperationOptions = {}): Promise<Uint8Array<ArrayBuffer>> {
    const request = { file: this.#number, size: BigInt(whole(size, U32)) };
    const start = (): Started => this.#native.file("receive", request);
    return (await run(this.#native, options.signal, start)).data ?? new Uint8Array();
  }

  /**
   * Sends a copy of `data`. Returns the number of bytes sent, maybe fewer. macOS refuses it: use
   * `file.write` there.
   */
  async send(data: Uint8Array, options: OperationOptions = {}): Promise<number> {
    return this.#send("send", data, options);
  }

  /**
   * As `send`, but the kernel reads the library's copy in place, and the promise ends once it has
   * let go of that. It needs io_uring, or the quirk "copyZeroCopySend", which allows an ordinary
   * send.
   */
  async sendZeroCopy(data: Uint8Array, options: OperationOptions = {}): Promise<number> {
    return this.#send("send_zero_copy", data, options);
  }

  async #send(name: string, data: Uint8Array, options: OperationOptions): Promise<number> {
    if (!(data instanceof Uint8Array)) throw invalid();
    const start = (): Started => this.#native.file(name, { file: this.#number, data });
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /**
   * Sends a copy of `data` as one datagram to an IPv4 or IPv6 address, or without one to the peer of
   * a connected socket.
   */
  async sendTo(data: Uint8Array, address?: Address, options: OperationOptions = {}): Promise<void> {
    await this.#sendTo("send_to", data, address, options);
  }

  /** As `sendTo`, but without the copy of the kernel, as for `sendZeroCopy`. */
  async sendToZeroCopy(
    data: Uint8Array,
    address?: Address,
    options: OperationOptions = {},
  ): Promise<void> {
    await this.#sendTo("send_to_zero_copy", data, address, options);
  }

  async #sendTo(
    name: string,
    data: Uint8Array,
    address: Address | undefined,
    options: OperationOptions,
    more: FileArguments = {},
  ): Promise<void> {
    if (!(data instanceof Uint8Array)) throw invalid();
    const family = address?.family ?? "ipv4";
    if (family !== "ipv4" && family !== "ipv6") throw invalid();
    const to = address === undefined ? {} : raw(address);
    await act(this.#native, options.signal, name, { ...more, ...to, file: this.#number, data });
  }

  /** As `sendTo`, with details. */
  async sendMessage(
    data: Uint8Array,
    address: Address | undefined,
    details: SendDetails,
    options: OperationOptions = {},
  ): Promise<void> {
    const time = details.transmitTime ?? 0n;
    if (typeof time !== "bigint" || BigInt.asUintN(64, time) !== time) throw invalid();
    const files = [
      BigInt(whole(details.interface ?? 0, U32)),
      BigInt(whole(details.segmentSize ?? 0, PORTS)),
      details.zeroCopy === true ? 1n : 0n,
      time,
    ];
    const more = { second: details.source ?? "", files };
    await this.#sendTo("send_message", data, address, options, more);
  }

  /**
   * Waits for the time at which a datagram was sent, which the setting "transmitReports" turns on.
   * It gives nothing for an error of the socket instead. Linux.
   */
  async receiveTransmitReport(options: OperationOptions = {}): Promise<TransmitReport | undefined> {
    const request = { file: this.#number };
    const start = (): Started => this.#native.file("receive_transmit_report", request);
    const { datagram } = await run(this.#native, options.signal, start);
    const [time = 0n, , , , , , id = 0n, reached] = datagram?.numbers ?? [];
    for (const stage of ["scheduled", "sent", "acknowledged"] as const) {
      if (STAGES[stage] === reached) return { id: Number(id), stage, time };
    }
    return undefined;
  }

  /** Receives up to `size` bytes, at least 1, of one datagram. */
  async receiveFrom(size: number, options: OperationOptions = {}): Promise<Datagram> {
    const request = { file: this.#number, size: BigInt(whole(size, U32)) };
    const start = (): Started => this.#native.file("receive_from", request);
    const ended = await run(this.#native, options.signal, start);
    const [found] = ended.addresses ?? [];
    const sender = found === undefined ? undefined : described(found);
    const datagram = {
      data: ended.data ?? new Uint8Array(),
      truncated: ended.ready === 1,
      details: detailed(ended.datagram),
    };
    return sender === undefined ? datagram : { ...datagram, sender };
  }

  /**
   * Sends copies of 1 to 16 open files and a byte over a connected Unix-domain socket. The files stay
   * open here. Both sides then share the position of a file, and whether a socket or pipe waits.
   * Windows refuses it.
   */
  async sendFiles(
    files: readonly File[],
    marker = 0,
    options: OperationOptions = {},
  ): Promise<void> {
    const numbers = files.map((file) => File.number(file));
    const request = { file: this.#number, flags: whole(marker, 255), files: numbers };
    await act(this.#native, options.signal, "send_files", request);
  }

  /**
   * Receives one byte and up to `most` files that were sent with it, at most 16. The result is
   * undefined at the end of the connection. The engine needs room for `most` more files. If more of
   * them come, all are closed: "LimitReached". macOS and Solaris need the quirk
   * "recvHandlesLateCloexec". Windows refuses it.
   */
  async receiveFiles(
    most = 16,
    options: OperationOptions = {},
  ): Promise<ReceivedFiles | undefined> {
    const request = { file: this.#number, size: BigInt(whole(most, U32)) };
    const start = (): Started => this.#native.file("receive_files", request);
    const { ready: marker, files = [] } = await run(this.#native, options.signal, start);
    if (marker === undefined) return undefined;
    return { marker, files: files.map((file) => new File(this.#native, file)) };
  }

  /**
   * Sets an option of a stream socket. "noDelay" and "keepAlive" are 0 or 1. "linger"
   * with 0 makes closing reset the connection, and "off" undoes that.
   */
  async setOption(
    option: StreamOption,
    value: number | bigint | "off",
    options: OperationOptions = {},
  ): Promise<void> {
    const flags = numbered(STREAM_OPTIONS, option);
    const size = optionValue(value);
    await act(this.#native, options.signal, "set_option", { file: this.#number, flags, size });
  }

  /** Sets an option of an IPv4 or IPv6 stream socket to a name. */
  async setOptionName(
    option: NameOption,
    name: string,
    options: OperationOptions = {},
  ): Promise<void> {
    const flags = numbered(NAME_OPTIONS, option);
    const request = { file: this.#number, flags, path: name };
    await act(this.#native, options.signal, "set_option_name", request);
  }

  /** Ends one or both directions of the connection. */
  async shutdown(direction: Direction, options: OperationOptions = {}): Promise<void> {
    const flags = numbered(DIRECTIONS, direction);
    await act(this.#native, options.signal, "shutdown", { file: this.#number, flags });
  }

  /** The address of the socket. Undefined for a Unix-domain socket without a name. */
  localAddress(): Address | undefined {
    return this.#address(false);
  }

  /** The address of the peer. "NotConnected" means that there is none. */
  peerAddress(): Address | undefined {
    return this.#address(true);
  }

  #address(peer: boolean): Address | undefined {
    const found = this.#native.address(this.#number, peer);
    if ("kind" in found) throw new CharonError(found);
    return described(found);
  }

  /** Closes the socket. "Busy" means that an operation still uses it. */
  async close(): Promise<void> {
    await this.file.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.file[Symbol.asyncDispose]();
  }
}
