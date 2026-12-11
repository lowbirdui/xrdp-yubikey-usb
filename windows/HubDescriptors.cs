using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RdpUsbMeasurement
{
    // All native requests are read-only queries defined in cfgmgr32.h and usbioctl.h.
    public static class HubDescriptors
    {
        private static readonly Guid HubInterface = new Guid("F18A0E88-C30C-11D0-8815-00A0C906BED8");
        private const uint DriverKeyName = (0x22u << 16) | (264u << 2);
        private const uint GetDescriptor = (0x22u << 16) | (260u << 2);
        private const int RequestSize = 12; // ULONG port + 8-byte USB setup packet

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int CM_Get_Device_Interface_List_SizeW(out uint characters, ref Guid cls,
            string instance, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int CM_Get_Device_Interface_ListW(ref Guid cls, string instance,
            [Out] byte[] buffer, uint characters, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint disposition, uint attributes, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle handle, uint code,
            byte[] input, uint inputSize, [Out] byte[] output, uint outputSize, out uint received, IntPtr overlapped);

        private static string HubPath(string parent)
        {
            var cls = HubInterface;
            uint n;
            if (CM_Get_Device_Interface_List_SizeW(out n, ref cls, parent, 0) != 0 || n < 2 || n > 65536)
                throw new IOException("usb-hub-unresolved");
            var buffer = new byte[2 * n];
            if (CM_Get_Device_Interface_ListW(ref cls, parent, buffer, n, 0) != 0)
                throw new IOException("usb-hub-list");
            string[] paths = Encoding.Unicode.GetString(buffer).Split(new char[]{'\0'}, StringSplitOptions.RemoveEmptyEntries);
            if (paths.Length != 1) throw new IOException("usb-ambiguous-hub");
            return paths[0];
        }

        private static byte[] Query(SafeFileHandle hub, uint code, byte[] request)
        {
            byte[] output = new byte[request.Length];
            uint size;
            if (!DeviceIoControl(hub, code, request, (uint)request.Length, output, (uint)output.Length, out size, IntPtr.Zero))
                throw new IOException("usb-hub-query:" + Marshal.GetLastWin32Error());
            if (size > output.Length) throw new IOException("usb-hub-length");
            Array.Resize(ref output, (int)size);
            return output;
        }

        private static void CheckDriver(SafeFileHandle hub, uint port, string driver)
        {
            var request = new byte[4096];
            BitConverter.GetBytes(port).CopyTo(request, 0);
            byte[] result = Query(hub, DriverKeyName, request);
            if (result.Length < 10 || BitConverter.ToUInt32(result, 0) != port)
                throw new IOException("usb-driver-key-length");
            uint actual = BitConverter.ToUInt32(result, 4);
            if (actual < 10 || actual > result.Length || actual % 2 != 0)
                throw new IOException("usb-driver-key-length");
            string key = Encoding.Unicode.GetString(result, 8, (int)actual - 8).TrimEnd('\0');
            if (!String.Equals(driver, key, StringComparison.OrdinalIgnoreCase))
                throw new IOException("usb-port-identity");
        }

        private static byte[] Descriptor(SafeFileHandle hub, uint port, byte type, byte index, int length)
        {
            byte[] request = new byte[RequestSize + length];
            BitConverter.GetBytes(port).CopyTo(request, 0);
            request[4] = 0x80; request[5] = 6;
            request[6] = index; request[7] = type;
            BitConverter.GetBytes((ushort)length).CopyTo(request, 10);
            byte[] reply = Query(hub, GetDescriptor, request);
            if (reply.Length != request.Length || BitConverter.ToUInt32(reply, 0) != port)
                throw new IOException("usb-descriptor-short");
            byte[] payload = new byte[length];
            Array.Copy(reply, RequestSize, payload, 0, length);
            if (payload[1] != type) throw new IOException("usb-descriptor-type");
            return payload;
        }

        public sealed class Configuration
        {
            public int index, value, bytes, bNumInterfaces;
            public string sha256;
            public List<string> interfaces = new List<string>();
        }

        public sealed class Result
        {
            public string vid_pid, device_sha256;
            public int device_descriptor_bytes;
            public List<Configuration> configurations = new List<Configuration>();
        }

        private static string Digest(byte[] bytes)
        {
            using (var h = SHA256.Create())
                return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
        }

        public static Configuration ParseConfiguration(byte[] raw, int index)
        {
            if (raw == null || raw.Length < 9 || raw[0] != 9 || raw[1] != 2 ||
                BitConverter.ToUInt16(raw, 2) != raw.Length || raw[4] == 0 || raw[5] == 0)
                throw new IOException("usb-config-header");
            var result = new Configuration { index = index, value = raw[5], bytes = raw.Length,
                bNumInterfaces = raw[4], sha256 = Digest(raw) };
            var defaults = new HashSet<int>();
            var numbers = new HashSet<int>();
            var alternate = new HashSet<int>();
            for (int p = 9; p < raw.Length; )
            {
                if (raw.Length - p < 2 || raw[p] < 2 || raw[p] > raw.Length - p || raw[p+1] == 2)
                    throw new IOException("usb-config-framing");
                if (raw[p + 1] == 4)
                {
                    if (raw[p] < 9) throw new IOException("usb-interface-short");
                    int num = raw[p+2], alt = raw[p+3];
                    if (!alternate.Add((num << 8) | alt)) throw new IOException("usb-duplicate-interface");
                    numbers.Add(num);
                    if (alt == 0)
                    {
                        defaults.Add(num);
                        result.interfaces.Add(String.Format("{0:x2}:{1:x2}:{2:x2}:{3:x2}",
                            num, raw[p+5], raw[p+6], raw[p+7]));
                    }
                }
                p += raw[p];
            }
            if (numbers.Count != result.bNumInterfaces || !defaults.SetEquals(numbers))
                throw new IOException("usb-interface-count");
            return result;
        }

        public static Result Read(string parent, uint port, string driver, ushort product)
        {
            if (port == 0 || port > 255 || String.IsNullOrEmpty(driver)) throw new IOException("usb-port");
            using (var hub = CreateFile(HubPath(parent), 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (hub.IsInvalid) throw new IOException("usb-hub-open:" + Marshal.GetLastWin32Error());
                CheckDriver(hub, port, driver);
                var dev = Descriptor(hub, port, 1, 0, 18);
                if (dev[0] != 18 || BitConverter.ToUInt16(dev, 8) != 0x1050 ||
                    BitConverter.ToUInt16(dev, 10) != product || dev[17] == 0)
                    throw new IOException("usb-device-identity");
                var result = new Result { vid_pid = "1050:" + product.ToString("x4"),
                    device_descriptor_bytes = dev.Length, device_sha256 = Digest(dev) };
                var values = new HashSet<int>();
                for (int i = 0; i < dev[17]; ++i)
                {
                    var prefix = Descriptor(hub, port, 2, (byte)i, 9);
                    int length = BitConverter.ToUInt16(prefix, 2);
                    if (length < 9) throw new IOException("usb-config-length");
                    var raw = Descriptor(hub, port, 2, (byte)i, length);
                    for (int j = 0; j < prefix.Length; ++j)
                        if (prefix[j] != raw[j]) throw new IOException("usb-configuration-changed");
                    var config = ParseConfiguration(raw, i);
                    if (!values.Add(config.value)) throw new IOException("usb-duplicate-configuration");
                    result.configurations.Add(config);
                }
                CheckDriver(hub, port, driver);
                return result;
            }
        }
    }
}
