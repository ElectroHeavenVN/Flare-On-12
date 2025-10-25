using Gee.External.Capstone;
using Gee.External.Capstone.Arm64;
using Gee.External.Capstone.X86;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace DisCapNTFSM
{
    internal static class Program
    {
        internal static void Main(string[] args)
        {
            Console.Clear();

            Console.WriteLine("Disassembling Main_14000C0B0...");
            //for faster access
            Dictionary<ulong, X86Instruction> instructionDict = [];
            Dictionary<ulong, int> instructionIndexes = [];
            X86Instruction[] instructions;
            using (var disassembler = CapstoneDisassembler.CreateX86Disassembler(X86DisassembleMode.Bit64))
            {
                disassembler.EnableInstructionDetails = true;
                disassembler.DisassembleSyntax = DisassembleSyntax.Intel;
                byte[] data = File.ReadAllBytes(@"..\..\..\..\ntfsm.exe");
                data = data[0xb4b0..];
                instructions = disassembler.Disassemble(data, 0x14000C0B0);
                for (int i = 0; i < instructions.Length; i++)
                {
                    X86Instruction? instruction = instructions[i];
                    ulong address = (ulong)instruction.Address;
                    instructionDict[address] = instruction;
                    instructionIndexes[address] = i;
                }
            }

            Console.WriteLine("Reading jump table...");
            long jumpTableOffset = 13007800;
            int entryCount = 90781;
            ulong baseAddress = 0x140000000;
            Dictionary<int, ulong> jumpTable = [];
            using (var fs = new FileStream(@"..\..\..\..\ntfsm.exe", FileMode.Open, FileAccess.Read))
            {
                fs.Seek(jumpTableOffset, SeekOrigin.Begin);
                for (int i = 0; i < entryCount; i++)
                {
                    byte[] offsetBytes = new byte[4];
                    fs.ReadExactly(offsetBytes, 0, 4);
                    int relOffset = BitConverter.ToInt32(offsetBytes, 0);
                    ulong targetAddress = baseAddress + (ulong)relOffset;
                    if (!jumpTable.ContainsValue(targetAddress))
                        jumpTable.Add(i, targetAddress);
                }
            }

            //Console.WriteLine("Total cases in jump table: {0}", jumpTable.Count);
            //for (int state = jumpTable.Count - 1; state >= 0; state--)
            //{
            //    if (!instructionDict.TryGetValue(jumpTable[state], out X86Instruction? rdtsc))
            //    {
            //        jumpTable.Remove(state);
            //        continue;
            //    }
            //    if (rdtsc.Id != X86InstructionId.X86_INS_RDTSC)
            //    {
            //        jumpTable.Remove(state);
            //        continue;
            //    }
            //    if (!instructionIndexes.TryGetValue((ulong)rdtsc.Address, out int rdtscIndex))
            //    {
            //        jumpTable.Remove(state);
            //        continue;
            //    }
            //    X86Instruction mov_After_movsx = instructions[rdtscIndex + 15];
            //    if (mov_After_movsx.Id != X86InstructionId.X86_INS_MOV)
            //    {
            //        jumpTable.Remove(state);
            //        continue;
            //    }
            //    //mov     [rsp+59398h+var_2A648], al ; MUST be AL
            //    if (mov_After_movsx.Details.Operands.Length != 2 ||
            //        mov_After_movsx.Details.Operands[0].Type != X86OperandType.Memory ||
            //        mov_After_movsx.Details.Operands[1].Type != X86OperandType.Register ||
            //        mov_After_movsx.Details.Operands[1].Register.Id != X86RegisterId.X86_REG_AL)
            //    {
            //        jumpTable.Remove(state);
            //        continue;
            //    }
            //    //cmp     [rsp+59398h+var_2A648], 79h ; 
            //    X86Instruction cmp_After_mov = instructions[rdtscIndex + 16];
            //    if (cmp_After_mov.Id != X86InstructionId.X86_INS_CMP)
            //    {
            //        jumpTable.Remove(state);
            //        continue;
            //    }
            //}
            Console.WriteLine("After removing dead cases: {0}", jumpTable.Count);
            WriteFile("jumpTable.txt", jumpTable, kvp => $"{kvp.Key}: 0x{kvp.Value:x16}");

            Console.WriteLine("Building node list...");
            List<PasswordCharTreeNode> nodeList = [];
            foreach (var jumpEntry in jumpTable)
            {
                int index = instructionIndexes[jumpEntry.Value] + 16;
                X86Instruction cmp;
                do
                {
                    cmp = instructions[index];
                    index++;
                    if (cmp.Id != X86InstructionId.X86_INS_CMP || cmp.Details.Operands.Length != 2 || cmp.Details.Operands[1].Type != X86OperandType.Immediate)
                        break;
                    char character = (char)(cmp.Details.Operands[1].Immediate & 0xFF);
                    X86Instruction? jz = instructions[index];
                    index++;
                    if (jz.Id != X86InstructionId.X86_INS_JE || jz.Details.Operands.Length != 1 || jz.Details.Operands[0].Type != X86OperandType.Immediate)
                        break;
                    ulong jzTarget = (ulong)jz.Details.Operands[0].Immediate;
                    if (!instructionDict.TryGetValue(jzTarget, out X86Instruction? mov_jzTarget) ||
                        mov_jzTarget.Id != X86InstructionId.X86_INS_MOV ||
                        mov_jzTarget.Details.Operands.Length != 2 ||
                        mov_jzTarget.Details.Operands[0].Type != X86OperandType.Memory ||
                        mov_jzTarget.Details.Operands[1].Type != X86OperandType.Immediate)
                    {
                        break;
                    }
                    int nextState = (int)mov_jzTarget.Details.Operands[1].Immediate;
                    if (!jumpTable.ContainsKey(nextState))
                        break;
                    nodeList.Add(new PasswordCharTreeNode(jumpEntry.Value, character, jumpEntry.Key, nextState));
                }
                while (cmp.Id == X86InstructionId.X86_INS_CMP && cmp.Details.Operands.Length == 2 && cmp.Details.Operands[1].Type == X86OperandType.Immediate);
            }
            WriteFile("nodes.txt", nodeList);

            Console.WriteLine("Building password tree...");
            PasswordTreeNode pTree = new PasswordTreeNode();
            BuildPasswordTree(pTree, nodeList, 0);
            var passwords = pTree.GetAllPasswords();
            File.WriteAllLines("passwords.txt", passwords.Where(p => p.Length == 16));

            Console.WriteLine("Finished.");
            Console.ReadLine();
        }

        static void BuildPasswordTree(PasswordTreeNode pTree, List<PasswordCharTreeNode> nodeList, int state)
        {
            if (!pTree.CheckStackDepth())
                return;
            var childNodes = nodeList.Where(n => n.State == state);
            foreach (var child in childNodes)
                pTree.Insert(child.Character, child.NextState);
            foreach (var child in pTree.Children)
                BuildPasswordTree(child, nodeList, child.State);
        }

        static void WriteFile<T>(string name, IEnumerable<T> collection, Func<T, string>? toString = null)
        {
            using FileStream fstr = new FileStream(name, FileMode.Create, FileAccess.Write);
            using StreamWriter sw = new StreamWriter(fstr);
            foreach (var item in collection)
            {
                if (toString != null)
                    sw.WriteLine(toString(item));
                else
                    sw.WriteLine(item);
            }
        }
    }
}
