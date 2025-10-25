using System;
using System.Collections.Generic;
using System.Linq;

namespace DisCapNTFSM
{
    internal class PasswordTreeNode
    {
        readonly int MAX_STACK_DEPTH = 16;

        public char Character { get; set; }
        public int State { get; set; }
        public PasswordTreeNode? Parent { get; set; } = null;
        public List<PasswordTreeNode> Children { get; set; } = [];

        int stackDepth = 0;

        public PasswordTreeNode() { }

        public PasswordTreeNode(PasswordTreeNode parent, char character, int newState)
        {
            stackDepth = parent.stackDepth + 1;
            if (stackDepth > MAX_STACK_DEPTH)
                throw new StackOverflowException("Maximum stack depth exceeded in PasswordTreeNode.");
            Character = character;
            State = newState;
            Parent = parent;
        }

        public void Insert(char character, int newState)
        {
            if (Children.Any(c => c.State == newState))
                return;
            var newNode = new PasswordTreeNode(this, character, newState);
            Children.Add(newNode);
        }

        public bool CheckStackDepth() => stackDepth + 1 <= MAX_STACK_DEPTH;

        public List<string> GetAllPasswords(string currentPrefix = "", int currentDepth = 0)
        {
            List<string> passwords = [];
            if (currentDepth > MAX_STACK_DEPTH)
                return passwords;
            string newPrefix = currentPrefix;
            if (Character != '\0') 
                newPrefix += Character;
            if (Children.Count == 0)
                passwords.Add(newPrefix);
            else
            {
                foreach (var child in Children)
                    passwords.AddRange(child.GetAllPasswords(newPrefix, currentDepth + 1));
            }
            return passwords;
        }

        public string GetPassword()
        {
            if (Parent == null)
                return "";
            return Parent.GetPassword() + Character;
        }
    }
}
