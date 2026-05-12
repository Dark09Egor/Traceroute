using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Diagnostics;
using System.Text;
using System.Runtime.InteropServices;

class Traceroute
{
    // Структура ICMP-заголовка (упакована в памяти)
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct IcmpHeader
    {
        public byte Type;        // 8 для Echo Request, 0 для Echo Reply
        public byte Code;        // 0
        public ushort Checksum;  // Контрольная сумма
        public ushort Identifier; // ID процесса
        public ushort SequenceNumber;

        // Данные идут после заголовка (можно добавить отдельно)
    }

    // Структура IP-заголовка (упрощенная, для разбора ответов)
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct IpHeader
    {
        public byte VersionAndIhl;
        public byte TypeOfService;
        public ushort TotalLength;
        public ushort Identification;
        public ushort FlagsAndOffset;
        public byte TTL;
        public byte Protocol;
        public ushort Checksum;
        public uint SourceAddress;
        public uint DestinationAddress;
        // Опции и данные идут после
    }

    // Структура ICMP-заголовка в ответе
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct IcmpEchoHeader
    {
        public byte Type;
        public byte Code;
        public ushort Checksum;
        public ushort Identifier;
        public ushort SequenceNumber;
    }

    static void Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.WriteLine("Usage: Traceroute.exe <IP address or hostname>");
            Console.WriteLine("Example: Traceroute.exe 8.8.8.8");
            return;
        }

        string targetHost = args[0];

        try
        {
            // Разрешаем имя хоста в IP-адрес
            IPAddress targetIp = ResolveHost(targetHost);
            Console.WriteLine($"Tracing route to {targetHost} [{targetIp}]");
            Console.WriteLine("Maximum 30 hops:");
            Console.WriteLine();

            // Запускаем трассировку
            RunTraceroute(targetIp);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
    }

    static IPAddress ResolveHost(string host)
    {
        // Если уже IP-адрес
        if (IPAddress.TryParse(host, out IPAddress ip))
            return ip;

        // Иначе разрешаем через DNS
        IPHostEntry entry = Dns.GetHostEntry(host);
        if (entry.AddressList.Length > 0)
        {
            // Берем первый IPv4 адрес
            foreach (var addr in entry.AddressList)
            {
                if (addr.AddressFamily == AddressFamily.InterNetwork)
                    return addr;
            }
            return entry.AddressList[0];
        }

        throw new Exception($"Cannot resolve host: {host}");
    }

    static void RunTraceroute(IPAddress targetIp)
    {
        const int maxHops = 30;
        const int packetsPerHop = 3;
        const int timeoutMs = 3000;

        // Уникальный идентификатор для наших ICMP-пакетов (обычно PID)
        ushort ourIdentifier = (ushort)Process.GetCurrentProcess().Id;
        ushort sequenceNumber = 1;

        // Статистика по каждому переходу
        for (int ttl = 1; ttl <= maxHops; ttl++)
        {
            Console.Write($"{ttl,2}");

            bool reachedTarget = false;
            var hopAddresses = new IPAddress[packetsPerHop];
            var hopTimes = new long[packetsPerHop];

            for (int attempt = 0; attempt < packetsPerHop; attempt++)
            {
                // Создаем сокет для отправки и приема ICMP
                using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp))
                {
                    // Устанавливаем TTL для сокета
                    socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, ttl);

                    // Устанавливаем таймаут приема
                    socket.ReceiveTimeout = timeoutMs;

                    try
                    {
                        // Привязываем сокет для получения ответов
                        socket.Bind(new IPEndPoint(IPAddress.Any, 0));

                        // Формируем ICMP Echo Request пакет
                        byte[] icmpPacket = BuildIcmpPacket(ourIdentifier, sequenceNumber);

                        // Засекаем время отправки
                        var stopwatch = Stopwatch.StartNew();

                        // Отправляем пакет
                        IPEndPoint targetEndpoint = new IPEndPoint(targetIp, 0);
                        socket.SendTo(icmpPacket, targetEndpoint);

                        // Ждем ответ
                        byte[] receiveBuffer = new byte[1024];
                        EndPoint remoteEndpoint = new IPEndPoint(IPAddress.Any, 0);

                        try
                        {
                            int bytesReceived = socket.ReceiveFrom(receiveBuffer, ref remoteEndpoint);
                            stopwatch.Stop();

                            long elapsedMs = stopwatch.ElapsedMilliseconds;
                            IPAddress responderIp = ((IPEndPoint)remoteEndpoint).Address;

                            // Разбираем полученный пакет
                            if (ParseIcmpResponse(receiveBuffer, bytesReceived, ourIdentifier, sequenceNumber, responderIp, targetIp))
                            {
                                hopTimes[attempt] = elapsedMs;
                                hopAddresses[attempt] = responderIp;

                                if (responderIp.Equals(targetIp))
                                    reachedTarget = true;
                            }
                            else
                            {
                                // Получили не наш пакет или неизвестный тип
                                hopTimes[attempt] = -1;
                            }
                        }
                        catch (SocketException ex)
                        {
                            if (ex.SocketErrorCode == SocketError.TimedOut)
                            {
                                hopTimes[attempt] = -1;
                                hopAddresses[attempt] = null;
                            }
                            else
                            {
                                throw;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($" Error on hop {ttl}: {ex.Message}");
                        hopTimes[attempt] = -1;
                    }
                }

                sequenceNumber++; // Увеличиваем sequence number для следующего пакета
                Thread.Sleep(100); // Небольшая задержка между пакетами
            }

            // Выводим результаты для текущего TTL
            for (int i = 0; i < packetsPerHop; i++)
            {
                if (hopTimes[i] >= 0)
                    Console.Write($" {hopTimes[i],-5} ms");
                else
                    Console.Write("     *   ");
            }

            // Определяем IP для вывода
            IPAddress displayIp = null;
            for (int i = 0; i < packetsPerHop; i++)
            {
                if (hopAddresses[i] != null)
                {
                    displayIp = hopAddresses[i];
                    break;
                }
            }

            if (displayIp != null)
                Console.WriteLine($"  {displayIp}");
            else
                Console.WriteLine("  *");

            if (reachedTarget)
            {
                Console.WriteLine($"\nTrace complete. Reached {targetIp}");
                break;
            }
        }
    }

    static byte[] BuildIcmpPacket(ushort identifier, ushort sequenceNumber)
    {
        // Размер данных (можно добавить timestamp или любые данные)
        const int dataSize = 32;
        byte[] data = new byte[dataSize];

        // Заполняем данные тестовыми байтами
        for (int i = 0; i < dataSize; i++)
            data[i] = (byte)(i % 256);

        // Вычисляем общий размер пакета: заголовок ICMP (8 байт) + данные
        int packetSize = Marshal.SizeOf<IcmpHeader>() + dataSize;
        byte[] packet = new byte[packetSize];

        // Заполняем ICMP-заголовок
        IcmpHeader header = new IcmpHeader();
        header.Type = 8;           // Echo Request
        header.Code = 0;
        header.Checksum = 0;       // Сначала 0
        header.Identifier = identifier;
        header.SequenceNumber = sequenceNumber;

        // Копируем заголовок в массив
        IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf<IcmpHeader>());
        Marshal.StructureToPtr(header, ptr, false);
        Marshal.Copy(ptr, packet, 0, Marshal.SizeOf<IcmpHeader>());
        Marshal.FreeHGlobal(ptr);

        // Копируем данные
        Array.Copy(data, 0, packet, Marshal.SizeOf<IcmpHeader>(), dataSize);

        // Вычисляем контрольную сумму ICMP (заголовок + данные)
        ushort checksum = ComputeChecksum(packet, 0, packetSize);

        // Подставляем контрольную сумму в пакет (первые 2 байта после Type и Code)
        byte[] checksumBytes = BitConverter.GetBytes(checksum);
        packet[2] = checksumBytes[0];
        packet[3] = checksumBytes[1];

        return packet;
    }

    static ushort ComputeChecksum(byte[] data, int offset, int length)
    {
        long sum = 0;

        // Суммируем по 2 байта (16 бит)
        for (int i = offset; i < length - 1; i += 2)
        {
            sum += BitConverter.ToUInt16(data, i);
        }

        // Если нечетное количество байт, добавляем последний байт
        if (length % 2 != 0)
        {
            sum += data[length - 1];
        }

        // Складываем старшие и младшие биты
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum; // Побитовое НЕ
    }

    static bool ParseIcmpResponse(byte[] buffer, int bytesReceived, ushort expectedId,
                                   ushort expectedSeq, IPAddress responderIp, IPAddress targetIp)
    {
        // В ответе может быть IP-заголовок + ICMP
        // Для простоты пропускаем IP-заголовок (20 байт для IPv4 без опций)
        int icmpOffset = 20;

        if (bytesReceived <= icmpOffset + Marshal.SizeOf<IcmpEchoHeader>())
            return false;

        // Читаем ICMP-заголовок из ответа
        IcmpEchoHeader icmpReply;
        IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf<IcmpEchoHeader>());
        Marshal.Copy(buffer, icmpOffset, ptr, Marshal.SizeOf<IcmpEchoHeader>());
        icmpReply = Marshal.PtrToStructure<IcmpEchoHeader>(ptr);
        Marshal.FreeHGlobal(ptr);

        // Если это Echo Reply от целевого узла
        if (icmpReply.Type == 0 && icmpReply.Code == 0)
        {
            return icmpReply.Identifier == expectedId && responderIp.Equals(targetIp);
        }

        // Если это Time Exceeded от промежуточного роутера
        // В этом случае внутри ICMP-пакета находится оригинальный ICMP Echo Request
        if (icmpReply.Type == 11 && icmpReply.Code == 0)
        {
            // Проверяем, что вложенный ICMP - наш
            int innerIcmpOffset = icmpOffset + 8 + 20; // ICMP заголовок (8) + IP заголовок (20)
            if (bytesReceived > innerIcmpOffset + Marshal.SizeOf<IcmpEchoHeader>())
            {
                IcmpEchoHeader innerIcmp;
                IntPtr ptr2 = Marshal.AllocHGlobal(Marshal.SizeOf<IcmpEchoHeader>());
                Marshal.Copy(buffer, innerIcmpOffset, ptr2, Marshal.SizeOf<IcmpEchoHeader>());
                innerIcmp = Marshal.PtrToStructure<IcmpEchoHeader>(ptr2);
                Marshal.FreeHGlobal(ptr2);

                return innerIcmp.Identifier == expectedId && innerIcmp.SequenceNumber == expectedSeq;
            }
        }

        return false;
    }
}