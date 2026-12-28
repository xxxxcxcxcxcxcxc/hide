using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Ndis;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using static Windows.Win32.PInvoke;
using static Windows.Win32.NetworkManagement.WindowsFilteringPlatform.FWP_DATA_TYPE;

namespace Hide.Desktop;

// Blocks belong to BFE until explicit unlock or reboot. Only the allowances
// belong to the worker's dynamic session. A dead worker therefore fails closed.
internal sealed unsafe class TrafficGuard : IDisposable
{
    private static readonly Guid Group = new("724bc270-0098-48bb-baff-34f3b14d1856");
    private static readonly Guid[] Layers = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_OUTBOUND_IPPACKET_V4, FWPM_LAYER_OUTBOUND_IPPACKET_V6];
    private static Guid Key(int i) => new($"724bc270-0098-48bb-baff-34f3b14d185{i}");
    private FWPM_ENGINE_HANDLE engine;
    private static void Check(uint result)
    {
        if (result != 0) throw new Win32Exception(unchecked((int)result));
    }
    private TrafficGuard(bool dynamic)
    {
        FWPM_SESSION0 session = new() { flags = dynamic ? 1u : 0u };
        FWPM_ENGINE_HANDLE handle;
        Check(FwpmEngineOpen0(default, 10, null, &session, &handle));
        engine = handle;
    }

    private void Transaction(Action body)
    {
        Check(FwpmTransactionBegin0(engine, 0));
        try { body(); Check(FwpmTransactionCommit0(engine)); }
        catch { FwpmTransactionAbort0(engine); throw; }
    }

    public static void Unlock()
    {
        using var policy = new TrafficGuard(false);
        policy.Transaction(() => {
            for (int i = 0; i < Layers.Length; i++)
            {
                var id = Key(i);
                var result = FwpmFilterDeleteByKey0(policy.engine, &id);
                if (result != 0x80320003) Check(result); // FWP_E_FILTER_NOT_FOUND
            }
            Guid sub = Group;
            var status = FwpmSubLayerDeleteByKey0(policy.engine, &sub);
            if (status != 0x80320007) Check(status); // FWP_E_SUBLAYER_NOT_FOUND
        });
    }

    public static TrafficGuard Lock()
    {
        using var basePolicy = new TrafficGuard(false);
        basePolicy.Transaction(() => {
            basePolicy.AddGroup(Group);
            for (int i = 0; i < Layers.Length; i++)
                basePolicy.Filter(Group, Layers[i], Key(i), false);
        });
        return new TrafficGuard(true);
    }

    private void AddGroup(Guid group)
    {
        fixed (char* name = "Hide! network protection")
        {
            FWPM_SUBLAYER0 sub = new() { subLayerKey = group, weight = 0x7FFF };
            sub.displayData.name = new PWSTR(name);
            Check(FwpmSubLayerAdd0(engine, &sub, default));
        }
    }

    private void Filter(Guid group, Guid layer, Guid key, bool permit, params FWPM_FILTER_CONDITION0[] conditions)
    {
        fixed (char* name = "Hide! tunnel")
        fixed (FWPM_FILTER_CONDITION0* ptr = conditions)
        {
            FWPM_FILTER0 filter = new() { layerKey = layer, subLayerKey = group, filterKey = key,
                numFilterConditions = (uint)conditions.Length, filterCondition = ptr };
            filter.displayData.name = new PWSTR(name);
            filter.action.type = permit ? FWP_ACTION_TYPE.FWP_ACTION_PERMIT : FWP_ACTION_TYPE.FWP_ACTION_BLOCK;
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = permit ? (byte)14 : (byte)1;
            Check(FwpmFilterAdd0(engine, &filter, default, null));
        }
    }

    private static FWPM_FILTER_CONDITION0 Address(IPAddress address)
    {
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) throw new NotSupportedException();
        FWPM_FILTER_CONDITION0 ip = new() { fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS };
        ip.conditionValue.type = FWP_UINT32;
        ip.conditionValue.uint32 = BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());
        return ip;
    }

    internal void AllowTransport(string binary, IPAddress address, int port) => Transport(Group, binary, address, port);
    private void Transport(Guid group, string binary, IPAddress address, int port)
    {
        var ip = Address(address);
        Check(FwpmGetAppIdFromFileName0(binary, out var app));
        try
        {
            FWPM_FILTER_CONDITION0 path = new() { fieldKey = FWPM_CONDITION_ALE_APP_ID };
            path.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            path.conditionValue.byteBlob = app;
            FWPM_FILTER_CONDITION0 service = new() { fieldKey = FWPM_CONDITION_IP_REMOTE_PORT };
            service.conditionValue.type = FWP_UINT16;
            service.conditionValue.uint16 = checked((ushort)port);
            Filter(group, Layers[0], Guid.NewGuid(), true, path, ip, service);
            Filter(group, Layers[2], Guid.NewGuid(), true, ip);
        }
        finally { FwpmFreeMemory0((void**)&app); }
    }

    internal void AllowAdapter(int index) => Adapter(Group,index);
    private void Adapter(Guid group, int index)
    {
        NET_LUID_LH luid;
        Check((uint)ConvertInterfaceIndexToLuid((uint)index, &luid));
        FWPM_FILTER_CONDITION0 tun = new() { fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE };
        tun.conditionValue.type = FWP_UINT64;
        tun.conditionValue.uint64 = &luid.Value;
        FWPM_FILTER_CONDITION0 loop = new() { fieldKey = FWPM_CONDITION_FLAGS, matchType = FWP_MATCH_TYPE.FWP_MATCH_FLAGS_ALL_SET };
        loop.conditionValue.type = FWP_UINT32;
        loop.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        foreach (var layer in Layers)
        {
            Filter(group, layer, Guid.NewGuid(), true, loop);
            Filter(group, layer, Guid.NewGuid(), true, tun);
        }
    }

    // Test only a single synthetic destination. Closing the session removes all lab objects.
    internal static TrafficGuard Lab(int index)
    {
        var lab = new TrafficGuard(true);
        var sub = Guid.NewGuid();
        try
        {
            lab.AddGroup(sub);
            lab.Transport(sub, Engine.Mihomo, IPAddress.Parse("192.0.2.1"), 443);
            if (index > 0) lab.Adapter(sub, index);
            foreach (var layer in new[]{ Layers[0], Layers[2] })
                lab.Filter(sub, layer, Guid.NewGuid(), false, Address(IPAddress.Parse("198.18.98.67")));
            return lab;
        }
        catch { lab.Dispose(); throw; }
    }

    public void Dispose()
    {
        if (!engine.IsNull) { Check(FwpmEngineClose0(engine)); engine = default; }
    }
}
