/* Copyright (c) Xen Project.
 * Copyright (c) Cloud Software Group, Inc.
 * All rights reserved.
 * 
 * Redistribution and use in source and binary forms, 
 * with or without modification, are permitted provided 
 * that the following conditions are met:
 * 
 * *   Redistributions of source code must retain the above 
 *     copyright notice, this list of conditions and the 
 *     following disclaimer.
 * *   Redistributions in binary form must reproduce the above 
 *     copyright notice, this list of conditions and the 
 *     following disclaimer in the documentation and/or other 
 *     materials provided with the distribution.
 * 
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND 
 * CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, 
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF 
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE 
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR 
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, 
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, 
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR 
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS 
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, 
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING 
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE 
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF 
 * SUCH DAMAGE.
 */

#include <ndis.h>
#include <procgrp.h>
#include <tcpip.h>
#include <ethernet.h>

#include "util.h"
#include "receiver.h"
#include "adapter.h"
#include "dbg_print.h"
#include "assert.h"

typedef struct _XENNET_RECEIVER_QUEUE {
    KSPIN_LOCK          Lock;
    PNET_BUFFER_LIST    Head;
    PNET_BUFFER_LIST    Tail;
    ULONG               Count;
} XENNET_RECEIVER_QUEUE, *PXENNET_RECEIVER_QUEUE;

struct _XENNET_RECEIVER {
    PXENNET_ADAPTER             Adapter;
    NDIS_HANDLE                 NetBufferListPool;
    ULONG                       ProcessorCount;
    ULONG                       RingCount;
    PNET_BUFFER_LIST            PutList;
    PNET_BUFFER_LIST            *GetList;
    XENNET_RECEIVER_QUEUE       *Queue;
    LONG                        Indicated;
    LONG                        Returned;
    XENVIF_VIF_OFFLOAD_OPTIONS  OffloadOptions;
    LONG64                      RscCoalescedPkts;
    LONG64                      RscCoalescedOctets;
    LONG64                      RscCoalesceEvents;
};

#define RECEIVER_POOL_TAG       'RteN'
#define IN_NDIS_MAX             1024

typedef struct _NET_BUFFER_LIST_RESERVED {
    PVOID   Cookie;
    // Host order
    USHORT  EtherType;
} NET_BUFFER_LIST_RESERVED, *PNET_BUFFER_LIST_RESERVED;

C_ASSERT(sizeof (NET_BUFFER_LIST_RESERVED) <= RTL_FIELD_SIZE(NET_BUFFER_LIST, MiniportReserved));

static FORCEINLINE PNET_BUFFER_LIST
__ReceiverGetNetBufferList(
    _In_ PXENNET_RECEIVER   Receiver
    )
{
    ULONG                   Index;
    PNET_BUFFER_LIST        NetBufferList;

    Index = KeGetCurrentProcessorNumberEx(NULL);

    NetBufferList = Receiver->GetList[Index];

    if (NetBufferList == NULL)
        Receiver->GetList[Index] =
            InterlockedExchangePointer(&Receiver->PutList, NULL);

    NetBufferList = Receiver->GetList[Index];

    if (NetBufferList == NULL)
        return NULL;

    Receiver->GetList[Index] = NET_BUFFER_LIST_NEXT_NBL(NetBufferList);
    NET_BUFFER_LIST_NEXT_NBL(NetBufferList) = NULL;

    return NetBufferList;
}

static FORCEINLINE VOID
__ReceiverPutNetBufferList(
    _In_ PXENNET_RECEIVER   Receiver,
    _In_ PNET_BUFFER_LIST   NetBufferList
    )
{
    PNET_BUFFER_LIST        Old;
    PNET_BUFFER_LIST        New;

    ASSERT3P(NET_BUFFER_LIST_NEXT_NBL(NetBufferList), ==, NULL);

    do {
        Old = Receiver->PutList;

        NET_BUFFER_LIST_NEXT_NBL(NetBufferList) = Old;
        New = NetBufferList;
    } while (InterlockedCompareExchangePointer(&Receiver->PutList, New, Old) != Old);
}

static PNET_BUFFER_LIST
__ReceiverAllocateNetBufferList(
    _In_ PXENNET_RECEIVER       Receiver,
    _In_ PMDL                   Mdl,
    _In_ ULONG                  Offset,
    _In_ ULONG                  Length,
    _In_ PXENVIF_PACKET_INFO    Info,
    _In_ PVOID                  Cookie
    )
{
    PNET_BUFFER_LIST            NetBufferList;

    ASSERT3U(KeGetCurrentIrql(), ==, DISPATCH_LEVEL);

    NetBufferList = __ReceiverGetNetBufferList(Receiver);
    if (NetBufferList != NULL) {
        PNET_BUFFER NetBuffer;

        NET_BUFFER_LIST_INFO(NetBufferList, TcpIpChecksumNetBufferListInfo) = NULL;
        NET_BUFFER_LIST_INFO(NetBufferList, Ieee8021QNetBufferListInfo) = NULL;
        NET_BUFFER_LIST_INFO(NetBufferList, NetBufferListHashInfo) = NULL;
        NET_BUFFER_LIST_INFO(NetBufferList, NetBufferListHashValue) = NULL;
        NET_BUFFER_LIST_INFO(NetBufferList, TcpRecvSegCoalesceInfo) = NULL;
        NET_BUFFER_LIST_INFO(NetBufferList, RscTcpTimestampDelta) = NULL;

        NetBuffer = NET_BUFFER_LIST_FIRST_NB(NetBufferList);
        NET_BUFFER_FIRST_MDL(NetBuffer) = Mdl;
        NET_BUFFER_CURRENT_MDL(NetBuffer) = Mdl;
        NET_BUFFER_DATA_OFFSET(NetBuffer) = Offset;
        NET_BUFFER_DATA_LENGTH(NetBuffer) = Length;
        NET_BUFFER_CURRENT_MDL_OFFSET(NetBuffer) = Offset;

        ASSERT3P(NET_BUFFER_NEXT_NB(NetBuffer), ==, NULL);
    } else {
        NetBufferList = NdisAllocateNetBufferAndNetBufferList(Receiver->NetBufferListPool,
                                                              0,
                                                              0,
                                                              Mdl,
                                                              Offset,
                                                              Length);
        ASSERT(IMPLY(NetBufferList != NULL, NET_BUFFER_LIST_NEXT_NBL(NetBufferList) == NULL));
    }

    if (NetBufferList != NULL) {
        PNET_BUFFER_LIST_RESERVED   ListReserved;
        USHORT                      EtherType = 0;

        if (Info->EthernetHeader.Length != 0) {
            PUCHAR              Buffer;
            PETHERNET_HEADER    EthernetHeader;

            Buffer = MmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority | MdlMappingNoExecute);
            if (Buffer != NULL) {
                EthernetHeader = (PETHERNET_HEADER)(Buffer + Offset + Info->EthernetHeader.Offset);
                EtherType = NTOHS(ETHERNET_HEADER_IS_TAGGED(EthernetHeader) ?
                                  EthernetHeader->Tagged.TypeOrLength :
                                  EthernetHeader->Untagged.TypeOrLength);
                if (EtherType <= ETHERNET_MTU)
                    EtherType = 0;
            }
        }

        ListReserved = (PNET_BUFFER_LIST_RESERVED)NET_BUFFER_LIST_MINIPORT_RESERVED(NetBufferList);
        ASSERT3P(ListReserved->Cookie, ==, NULL);
        ListReserved->Cookie = Cookie;
        ListReserved->EtherType = EtherType;
    }

    return NetBufferList;
}        

static PVOID
__ReceiverReleaseNetBufferList(
    _In_ PXENNET_RECEIVER       Receiver,
    _In_ PNET_BUFFER_LIST       NetBufferList,
    _In_ BOOLEAN                Cache
    )
{
    PNET_BUFFER_LIST_RESERVED   ListReserved;
    PVOID                       Cookie;

    ListReserved = (PNET_BUFFER_LIST_RESERVED)NET_BUFFER_LIST_MINIPORT_RESERVED(NetBufferList);
    Cookie = ListReserved->Cookie;
    ListReserved->Cookie = NULL;
    ListReserved->EtherType = 0;

    if (Cache)
        __ReceiverPutNetBufferList(Receiver, NetBufferList);
    else
        NdisFreeNetBufferList(NetBufferList);

    return Cookie;
}

static FORCEINLINE VOID
__ReceiverReturnNetBufferLists(
    _In_ PXENNET_RECEIVER   Receiver,
    _In_ PNET_BUFFER_LIST   NetBufferList,
    _In_ BOOLEAN            Cache
    )
{
    PXENVIF_VIF_INTERFACE   VifInterface;
    LONG                    Count;

    VifInterface = AdapterGetVifInterface(Receiver->Adapter);

    Count = 0;

    while (NetBufferList != NULL) {
        PNET_BUFFER_LIST        Next;
        PVOID                   Cookie;

        Next = NET_BUFFER_LIST_NEXT_NBL(NetBufferList);
        NET_BUFFER_LIST_NEXT_NBL(NetBufferList) = NULL;

        Cookie = __ReceiverReleaseNetBufferList(Receiver, NetBufferList, Cache);

        XENVIF_VIF(ReceiverReturnPacket,
                   VifInterface,
                   Cookie);

        Count++;

        NetBufferList = Next;
    }

    (VOID) InterlockedAdd(&Receiver->Returned, Count);
}

static PNET_BUFFER_LIST
__ReceiverReceivePacket(
    _In_ PXENNET_RECEIVER                       Receiver,
    _In_ PMDL                                   Mdl,
    _In_ ULONG                                  Offset,
    _In_ ULONG                                  Length,
    _In_ XENVIF_PACKET_CHECKSUM_FLAGS           Flags,
    _In_ USHORT                                 MaximumSegmentSize,
    _In_ USHORT                                 TagControlInformation,
    _In_ PXENVIF_PACKET_INFO                    Info,
    _In_ PXENVIF_PACKET_HASH                    Hash,
    _In_ PVOID                                  Cookie
    )
{
    PNET_BUFFER_LIST                            NetBufferList;
    NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO   csumInfo;

    NetBufferList = __ReceiverAllocateNetBufferList(Receiver,
                                                    Mdl,
                                                    Offset,
                                                    Length,
                                                    Info,
                                                    Cookie);
    if (NetBufferList == NULL)
        goto fail1;

    NetBufferList->SourceHandle = AdapterGetHandle(Receiver->Adapter);

    csumInfo.Value = 0;

    csumInfo.Receive.IpChecksumSucceeded = Flags.IpChecksumSucceeded;
    csumInfo.Receive.IpChecksumFailed = Flags.IpChecksumFailed;

    csumInfo.Receive.TcpChecksumSucceeded = Flags.TcpChecksumSucceeded;
    csumInfo.Receive.TcpChecksumFailed = Flags.TcpChecksumFailed;

    csumInfo.Receive.UdpChecksumSucceeded = Flags.UdpChecksumSucceeded;
    csumInfo.Receive.UdpChecksumFailed = Flags.UdpChecksumFailed;

    // XENVIF only passes up a TCP packet larger than its MSS if large
    // receive offload is enabled (i.e. RSC is enabled for that IP version)
    // and the packet satisfies the RSC coalescing rules. Such packets must
    // be indicated as coalesced segments.
    if (MaximumSegmentSize != 0 &&
        Info->TcpHeader.Length != 0 &&
        Length > Info->Length) {
        ULONG   PayloadLength = Length - Info->Length;
        ULONG   SegmentCount;

        SegmentCount = (PayloadLength + MaximumSegmentSize - 1) / MaximumSegmentSize;

        if (SegmentCount > 1) {
            NET_BUFFER_LIST_COALESCED_SEG_COUNT(NetBufferList) = (USHORT)SegmentCount;
            NET_BUFFER_LIST_DUP_ACK_COUNT(NetBufferList) = 0;
            // All segments of a GSO packet carry the same timestamp so
            // RscTcpTimestampDelta remains zero.

            // "Indicating Coalesced Segments": the miniport must always set
            // IpChecksumSucceeded/TcpChecksumSucceeded on a coalesced
            // segment, and must set *ChecksumValueInvalid for any checksum
            // it did not recompute. XENVIF only passes up large packets
            // marked data_validated by the backend, always recomputes the
            // IPv4 header checksum of such packets, and only recomputes the
            // TCP checksum if NeedChecksumValue is set.
            csumInfo.Receive.TcpChecksumSucceeded = 1;
            csumInfo.Receive.TcpChecksumFailed = 0;
            if (!Receiver->OffloadOptions.NeedChecksumValue)
                csumInfo.Receive.TcpChecksumValueInvalid = 1;

            if (((PNET_BUFFER_LIST_RESERVED)
                 NET_BUFFER_LIST_MINIPORT_RESERVED(NetBufferList))->EtherType == ETHERTYPE_IPV4) {
                csumInfo.Receive.IpChecksumSucceeded = 1;
                csumInfo.Receive.IpChecksumFailed = 0;
            }

            (VOID) InterlockedAdd64(&Receiver->RscCoalescedPkts, SegmentCount);
            (VOID) InterlockedAdd64(&Receiver->RscCoalescedOctets, PayloadLength);
            (VOID) InterlockedIncrement64(&Receiver->RscCoalesceEvents);
        }
    }

    NET_BUFFER_LIST_INFO(NetBufferList, TcpIpChecksumNetBufferListInfo) = (PVOID)(ULONG_PTR)csumInfo.Value;

    if (TagControlInformation != 0) {
        NDIS_NET_BUFFER_LIST_8021Q_INFO Ieee8021QInfo;

        UNPACK_TAG_CONTROL_INFORMATION(TagControlInformation,
                                       Ieee8021QInfo.TagHeader.UserPriority,
                                       Ieee8021QInfo.TagHeader.CanonicalFormatId,
                                       Ieee8021QInfo.TagHeader.VlanId);

        if (Ieee8021QInfo.TagHeader.VlanId != 0)
            goto fail2;

        NET_BUFFER_LIST_INFO(NetBufferList, Ieee8021QNetBufferListInfo) = Ieee8021QInfo.Value;
    }

    switch (Hash->Algorithm) {
    case XENVIF_PACKET_HASH_ALGORITHM_TOEPLITZ:
        NET_BUFFER_LIST_SET_HASH_FUNCTION(NetBufferList,
                                          NdisHashFunctionToeplitz);
        break;

    default:
        goto done;
    }

    switch (Hash->Type) {
    case XENVIF_PACKET_HASH_TYPE_IPV4:
        NET_BUFFER_LIST_SET_HASH_TYPE(NetBufferList,
                                      NDIS_HASH_IPV4);
        break;

    case XENVIF_PACKET_HASH_TYPE_IPV4_TCP:
        NET_BUFFER_LIST_SET_HASH_TYPE(NetBufferList,
                                      NDIS_HASH_TCP_IPV4);
        break;

    case XENVIF_PACKET_HASH_TYPE_IPV6:
        NET_BUFFER_LIST_SET_HASH_TYPE(NetBufferList,
                                      NDIS_HASH_IPV6);
        break;

    case XENVIF_PACKET_HASH_TYPE_IPV6_TCP:
        NET_BUFFER_LIST_SET_HASH_TYPE(NetBufferList,
                                      NDIS_HASH_TCP_IPV6);
        break;

    default:
        ASSERT(FALSE);
        break;
    }

    NET_BUFFER_LIST_SET_HASH_VALUE(NetBufferList,
                                   Hash->Value);

done:
    return NetBufferList;

fail2:
    (VOID) __ReceiverReleaseNetBufferList(Receiver, NetBufferList, TRUE);

fail1:
    return NULL;
}


static FORCEINLINE VOID
__IndicateReceiveNetBufferLists(
    _In_ PXENNET_RECEIVER   Receiver,
    _In_ PNET_BUFFER_LIST   Remaining,
    _In_ NDIS_PORT_NUMBER   PortNumber,
    _In_ ULONG              NumberOfNetBufferLists,
    _In_ ULONG              ReceiveFlags
    )
{
    PXENNET_ADAPTER         Adapter = Receiver->Adapter;
    NDIS_HANDLE             MiniportAdapterHandle = AdapterGetHandle(Adapter);
    PXENVIF_VIF_INTERFACE   VifInterface;
    ULONG                   Count = 0;
    ULONG                   NblMaxBatch = AdapterGetNblMaxBatchSize(Adapter);

    while (Remaining != NULL) {
        PNET_BUFFER_LIST    BatchTail = Remaining;
        PNET_BUFFER_LIST    NextNbl;
        ULONG               BatchCount = 1;
        ULONG               BatchFlags;
        USHORT              FirstEth;

        FirstEth = ((PNET_BUFFER_LIST_RESERVED)
                    NET_BUFFER_LIST_MINIPORT_RESERVED(Remaining))->EtherType;
        NextNbl = NET_BUFFER_LIST_NEXT_NBL(BatchTail);

        while (NextNbl != NULL && BatchCount < NblMaxBatch) {
            USHORT  CurEth;
            CurEth = ((PNET_BUFFER_LIST_RESERVED)
                      NET_BUFFER_LIST_MINIPORT_RESERVED(NextNbl))->EtherType;
            if (CurEth != FirstEth)
                break;
            BatchTail = NextNbl;
            NextNbl = NET_BUFFER_LIST_NEXT_NBL(BatchTail);
            BatchCount++;
        }

        NET_BUFFER_LIST_NEXT_NBL(BatchTail) = NULL;

        BatchFlags = ReceiveFlags;
        if (FirstEth != 0)
            BatchFlags |= NDIS_RECEIVE_FLAGS_SINGLE_ETHER_TYPE;
        else
            BatchFlags &= ~NDIS_RECEIVE_FLAGS_SINGLE_ETHER_TYPE;

        NdisMIndicateReceiveNetBufferLists(MiniportAdapterHandle,
                                           Remaining,
                                           PortNumber,
                                           BatchCount,
                                           BatchFlags);

        if (BatchFlags & NDIS_RECEIVE_FLAGS_RESOURCES) {
            PNET_BUFFER_LIST    Current = Remaining;

            VifInterface = AdapterGetVifInterface(Receiver->Adapter);

            while (Current != NULL) {
                PNET_BUFFER_LIST    Next = NET_BUFFER_LIST_NEXT_NBL(Current);
                NET_BUFFER_LIST_NEXT_NBL(Current) = NULL;

                PVOID Cookie = __ReceiverReleaseNetBufferList(Receiver,
                                                              Current,
                                                              FALSE);

                XENVIF_VIF(ReceiverReturnPacket,
                           VifInterface,
                           Cookie);

                Current = Next;
            }

            (VOID)InterlockedAdd(&Receiver->Returned, BatchCount);
        }

        Count += BatchCount;
        Remaining = NextNbl;
    }
    ASSERT3U(Count, ==, NumberOfNetBufferLists);
}

static VOID
__ReceiverPushPackets(
    _In_ PXENNET_RECEIVER   Receiver,
    _In_ ULONG              Index,
    _Out_ PBOOLEAN          Pause
    )
{
    ULONG                   Flags;
    LONG                    Indicated;
    LONG                    Returned;
    PXENNET_RECEIVER_QUEUE  Queue;
    PNET_BUFFER_LIST        NetBufferList;
    ULONG                   Count;

    Queue = &Receiver->Queue[Index];

    KeAcquireSpinLockAtDpcLevel(&Queue->Lock);

    NetBufferList = Queue->Head;
    Count = Queue->Count;
    *Pause = FALSE;

    Queue->Tail = Queue->Head = NULL;
    Queue->Count = 0;

    KeReleaseSpinLockFromDpcLevel(&Queue->Lock);

    if (Count == 0)
        return;

    Returned = Receiver->Returned;
    Indicated = InterlockedAdd(&Receiver->Indicated, Count);

    Flags = NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL |
            NDIS_RECEIVE_FLAGS_PERFECT_FILTERED;

    ASSERT3S(Indicated - Returned, >=, 0);
    if (Indicated - Returned > IN_NDIS_MAX) {
        Flags |= NDIS_RECEIVE_FLAGS_RESOURCES;
        *Pause = TRUE;
    }

    __IndicateReceiveNetBufferLists(Receiver,
                                    NetBufferList,
                                    NDIS_DEFAULT_PORT_NUMBER,
                                    Count,
                                    Flags);
}

NDIS_STATUS
ReceiverInitialize(
    _In_ PXENNET_ADAPTER            Adapter,
    _Outptr_ PXENNET_RECEIVER       *Receiver
    )
{
    NET_BUFFER_LIST_POOL_PARAMETERS Params;
    ULONG                           Index;
    NDIS_STATUS                     status;

    *Receiver = __AllocatePoolWithTag(NonPagedPool,
                                      sizeof(XENNET_RECEIVER),
                                      RECEIVER_POOL_TAG);

    status = NDIS_STATUS_RESOURCES;
    if (*Receiver == NULL)
        goto fail1;

    RtlZeroMemory(*Receiver, sizeof(XENNET_RECEIVER));
    (*Receiver)->Adapter = Adapter;

    (*Receiver)->ProcessorCount = KeQueryMaximumProcessorCountEx(ALL_PROCESSOR_GROUPS);
    XENVIF_VIF(QueryRingCount,
               AdapterGetVifInterface(Adapter),
               NULL,
               &(*Receiver)->RingCount);

    (*Receiver)->GetList = __AllocatePoolWithTag(NonPagedPool,
                                                 (*Receiver)->ProcessorCount * sizeof(PNET_BUFFER_LIST),
                                                 RECEIVER_POOL_TAG);
    if ((*Receiver)->GetList == NULL)
        goto fail2;

    (*Receiver)->Queue = __AllocatePoolWithTag(NonPagedPool,
                                               (*Receiver)->RingCount * sizeof(XENNET_RECEIVER_QUEUE),
                                               RECEIVER_POOL_TAG);
    if ((*Receiver)->Queue == NULL)
        goto fail3;

    RtlZeroMemory(&Params, sizeof(NET_BUFFER_LIST_POOL_PARAMETERS));
    Params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Params.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    Params.Header.Size = sizeof(Params);
    Params.ProtocolId = 0;
    Params.ContextSize = 0;
    Params.fAllocateNetBuffer = TRUE;
    Params.PoolTag = 'PteN';

    (*Receiver)->NetBufferListPool = NdisAllocateNetBufferListPool(AdapterGetHandle(Adapter),
                                                                   &Params);

    status = NDIS_STATUS_RESOURCES;
    if ((*Receiver)->NetBufferListPool == NULL)
        goto fail4;

    for (Index = 0; Index < (*Receiver)->RingCount; Index++) {
        PXENNET_RECEIVER_QUEUE  Queue = &(*Receiver)->Queue[Index];

        KeInitializeSpinLock(&Queue->Lock);
    }

    return NDIS_STATUS_SUCCESS;

fail4:
    Error("fail4\n");

    __FreePoolWithTag((*Receiver)->Queue, RECEIVER_POOL_TAG);
    (*Receiver)->Queue = NULL;

fail3:
    Error("fail3\n");

    __FreePoolWithTag((*Receiver)->GetList, RECEIVER_POOL_TAG);
    (*Receiver)->GetList = NULL;

fail2:
    Error("fail2\n");

    (*Receiver)->ProcessorCount = 0;
    (*Receiver)->RingCount = 0;
    __FreePoolWithTag(*Receiver, RECEIVER_POOL_TAG);
    *Receiver = NULL;

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

VOID
ReceiverTeardown(
    _In_ PXENNET_RECEIVER   Receiver
    )
{
    ULONG                   Index;
    PNET_BUFFER_LIST        NetBufferList;

    ASSERT(Receiver != NULL);

    ASSERT3U(Receiver->Returned, ==, Receiver->Indicated);

    for (Index = 0; Index < Receiver->ProcessorCount; Index++) {
        NetBufferList = Receiver->GetList[Index];

        while (NetBufferList != NULL) {
            PNET_BUFFER_LIST    Next;

            Next = NET_BUFFER_LIST_NEXT_NBL(NetBufferList);
            NET_BUFFER_LIST_NEXT_NBL(NetBufferList) = NULL;

            NdisFreeNetBufferList(NetBufferList);

            NetBufferList = Next;
        }
    }

    NetBufferList = Receiver->PutList;
    while (NetBufferList != NULL) {
        PNET_BUFFER_LIST    Next;

        Next = NET_BUFFER_LIST_NEXT_NBL(NetBufferList);
        NET_BUFFER_LIST_NEXT_NBL(NetBufferList) = NULL;

        NdisFreeNetBufferList(NetBufferList);

        NetBufferList = Next;
    }

    NdisFreeNetBufferListPool(Receiver->NetBufferListPool);
    Receiver->NetBufferListPool = NULL;

    __FreePoolWithTag(Receiver->Queue, RECEIVER_POOL_TAG);
    Receiver->Queue = NULL;

    __FreePoolWithTag(Receiver->GetList, RECEIVER_POOL_TAG);
    Receiver->GetList = NULL;

    Receiver->RingCount = 0;
    Receiver->ProcessorCount = 0;

    Receiver->Adapter = NULL;

    __FreePoolWithTag(Receiver, RECEIVER_POOL_TAG);
}

VOID
ReceiverReturnNetBufferLists(
    _In_ PXENNET_RECEIVER   Receiver,
    _In_ PNET_BUFFER_LIST   NetBufferList,
    _In_ ULONG              ReturnFlags
    )
{
    UNREFERENCED_PARAMETER(ReturnFlags);

    __ReceiverReturnNetBufferLists(Receiver, NetBufferList, TRUE);
}

VOID
ReceiverQueuePacket(
    _In_ PXENNET_RECEIVER               Receiver,
    _In_ ULONG                          Index,
    _In_ PMDL                           Mdl,
    _In_ ULONG                          Offset,
    _In_ ULONG                          Length,
    _In_ XENVIF_PACKET_CHECKSUM_FLAGS   Flags,
    _In_ USHORT                         MaximumSegmentSize,
    _In_ USHORT                         TagControlInformation,
    _In_ PXENVIF_PACKET_INFO            Info,
    _In_ PXENVIF_PACKET_HASH            Hash,
    _In_ BOOLEAN                        More,
    _In_ PVOID                          Cookie,
    _Out_ PBOOLEAN                      Pause
    )
{
    PXENVIF_VIF_INTERFACE               VifInterface;
    PNET_BUFFER_LIST                    NetBufferList;
    PXENNET_RECEIVER_QUEUE              Queue;
    BOOLEAN                             Push = !More;

    VifInterface = AdapterGetVifInterface(Receiver->Adapter);

    NetBufferList = __ReceiverReceivePacket(Receiver,
                                            Mdl,
                                            Offset,
                                            Length,
                                            Flags,
                                            MaximumSegmentSize,
                                            TagControlInformation,
                                            Info,
                                            Hash,
                                            Cookie);
    if (NetBufferList == NULL) {
        XENVIF_VIF(ReceiverReturnPacket,
                   VifInterface,
                   Cookie);
        goto done;
    }

    Queue = &Receiver->Queue[Index];

    KeAcquireSpinLockAtDpcLevel(&Queue->Lock);

    if (Queue->Head == NULL) {
        ASSERT3U(Queue->Count, ==, 0);
        Queue->Head = Queue->Tail = NetBufferList;
    } else {
        NET_BUFFER_LIST_NEXT_NBL(Queue->Tail) = NetBufferList;
        Queue->Tail = NetBufferList;
    }
    Queue->Count++;

    // If we need to indicate low resources, then push the queued packets to NDIS.
    if (!Push &&
        Receiver->Indicated + Queue->Count - Receiver->Returned > IN_NDIS_MAX)
        Push = TRUE;

    KeReleaseSpinLockFromDpcLevel(&Queue->Lock);

done:
    *Pause = FALSE;

    if (Push)
        __ReceiverPushPackets(Receiver, Index, Pause);
}

PXENVIF_VIF_OFFLOAD_OPTIONS
ReceiverOffloadOptions(
    _In_ PXENNET_RECEIVER   Receiver
    )
{
    return &Receiver->OffloadOptions;
}

VOID
ReceiverQueryRscStatistics(
    _In_ PXENNET_RECEIVER           Receiver,
    _Out_ PNDIS_RSC_STATISTICS_INFO Statistics
    )
{
    RtlZeroMemory(Statistics, sizeof (NDIS_RSC_STATISTICS_INFO));

    Statistics->Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Statistics->Header.Revision = NDIS_RSC_STATISTICS_REVISION_1;
    Statistics->Header.Size = NDIS_SIZEOF_RSC_STATISTICS_REVISION_1;

    Statistics->CoalescedPkts = (ULONG64)ReadNoFence64(&Receiver->RscCoalescedPkts);
    Statistics->CoalescedOctets = (ULONG64)ReadNoFence64(&Receiver->RscCoalescedOctets);
    Statistics->CoalesceEvents = (ULONG64)ReadNoFence64(&Receiver->RscCoalesceEvents);
    // Coalescing is never abandoned part way through a packet
    Statistics->Aborts = 0;
}

VOID
ReceiverEnable(
    _In_ PXENNET_RECEIVER   Receiver
    )
{
    PXENNET_ADAPTER         Adapter = Receiver->Adapter;

    Info("%ws: <====>\n",
         AdapterGetLocation(Adapter));
}

VOID
ReceiverDisable(
    _In_ PXENNET_RECEIVER   Receiver
    )
{
    PXENNET_ADAPTER         Adapter = Receiver->Adapter;

    Info("%ws: <====> (Indicated = %u Returned = %u)\n",
         AdapterGetLocation(Adapter),
         Receiver->Indicated,
         Receiver->Returned);
}
