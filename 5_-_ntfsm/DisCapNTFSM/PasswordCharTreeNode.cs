namespace DisCapNTFSM
{
    internal class PasswordCharTreeNode
    {
        public PasswordCharTreeNode(ulong address, char character, int newState, int nextState)
        {
            Address = address;
            Character = character;
            State = newState;
            NextState = nextState;
        }

        public ulong Address { get; }
        public char Character { get; }
        public int State { get; }
        public int NextState { get; }

        public override string ToString()
        {
            return $"Address: 0x{Address:X16}, char: '{Character}', state: {State}, next state: {NextState}";
        }
    }
}
